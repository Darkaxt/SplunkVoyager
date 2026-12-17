"""Release 13.1 (L1): the credential values an event holds, each with a verdict the reader can check.

A masked "password=****" cannot be checked: a hash, a redaction or a variable reference reads the same (owner,
2026-12-11: "a security report must be able to validate that the afirmation is indeed valid"). So every value the
report masks is collected here from the event text, with the account the record names, the field that carried it
and a verdict with its reason. Only values in clear are leaks.
"""
import json
import re

from voyager import pivot_graph
from voyager.analyzers import incident as _inc

CLEAR, HASHED, REDACTED, PLACEHOLDER, KEY_ID, PRIVATE_KEY, TOKEN = (
    "in clear", "hashed", "redacted", "placeholder", "key ID", "private key", "token")

_HASH = (
    # the body a digest is written as: hex, or base64 (a short or mixed word after "md5-" is a password)
    (re.compile(r"(?i)^(?:hmac-)?(?:md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-\d+|blake2\w*)[:$=-]"
                r"(?:[0-9a-f]{16,}|[A-Za-z0-9+/]{20,}={0,2})$"), "an algorithm-prefixed digest"),
    (re.compile(r"^\$(?:1|2[abxy]?|5|6|y|7|gy|argon2(?:id|i|d)|pbkdf2[\w-]*|scrypt|sha1|md5|[PH])\$"), "a crypt string"),
    (re.compile(r"(?i)^\{(?:SSHA\d*|SHA\d*|SMD5|MD5|CRYPT|PBKDF2[^}]*|ARGON2)\}\S+$"), "an LDAP-style hashed value"),
    (re.compile(r"(?i)^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$"), "a bare hex digest (MD5/SHA)"),
    (re.compile(r"^(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==)$"),
     "a Base64-encoded digest (MD5/SHA)"),
)
_REDACTED = (re.compile(r"^(?:\*+|•+|#+|x{3,}|X{3,})$"), "only mask characters")
_REDACT_WORD = (re.compile(r"(?i)^[\[<(]?(?:redacted|masked|hidden|removed|filtered|obfuscated|sanitized|censored"
                           r"|protected|not ?shown)[\]>)]?$"), "a redaction word")
_PLACEHOLDERS = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Za-z_]\w*%|\{\{[^}]*\}\}|%[sd]"
                           r"|<[A-Za-z_][\w-]*>|\?)$")
_LITERAL_WORDS = frozenset({
    "null", "none", "nil", "true", "false", "undefined", "empty", "n/a", "na", "nan", "yes", "no",
    "apikey", "api_key", "api-key", "bearer", "basic", "digest", "negotiate", "ntlm", "oauth", "kerberos",
    "token", "secret", "password", "passwd", "pass", "pwd", "credential", "credentials", "authorization",
    "anonymous", "unknown", "default", "changeme", "placeholder",
})
_AUTH_SCHEME_OR_ALG = re.compile(
    r"(?i)^(?:[a-z]{2,6}4-[a-z0-9-]+|hmac-?sha-?\d+|scram-?sha-?\d+(?:-plus)?|pbkdf2(?:-hmac-sha\d+)?"
    r"|(?:rs|hs|es|ps)(?:256|384|512)|sha-?(?:1|224|256|384|512)|md5|ed25519|ecdsa|dpop|vapid|hoba|mutual|s3v4)$"
)
_SIGNED_HDR_CRED = re.compile(r"(?i)^(?:credential|signedheaders|x-[a-z]{2,6}-[a-z-]+)=")
_RESOURCE_URI = re.compile(r"(?i)^(?:[a-z]{2,6}:[a-z0-9-]+:(?:[a-z0-9-]*:){1,3}\S+|urn:|https?://|ftps?://|ldaps?://|ssh://|mailto:)")
_WILDCARD = re.compile(r"^(?:[A-Za-z0-9_.:\\-]{2,}\.[*+][?]?\$?|(?:[a-z_.-]{2,}|[A-Z_.-]{2,})[*?]+)$")
_UPPER_SNAKE = re.compile(r"^[A-Z]{2,}(?:_[A-Z]+)+$")
_CODE_EXPR = re.compile(
    r"(?i)^(?:os|sys|env|process\.env|system|config|settings|secrets?|vault|this|self|cls|ctx|req|request|args|kwargs|params|props)\.[a-z_][\w.]*[\(\[]?$"
)
_FUNC_CALL = re.compile(r"^[A-Za-z_][\w.]*[\(\[]$")
_CLOUD_SESSION_TOKEN = re.compile(r"^(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)[A-Za-z0-9+/=_-]{20,}")
_PRESIGNED = re.compile(r"(?i)(?:X-[A-Za-z]{2,6}-(?:Signature|Expires|Credential|Security-Token)|[a-z]{2,6}4_request)")
_KEYID = re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$")
# Release 14.2 (owner, 2026-12-11): a long value of an encoding alphabet with letters and digits (base64, hex, a JWT)
# is a token or key a program sends, not a password a person types; a passphrase of words has no digits
_JWT = re.compile(r"^eyJ[\w-]+\.[\w-]+\.[\w-]*$")
_UUID = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HEX_ID = re.compile(r"(?i)^[0-9a-f]{16,}$")
_ENCODED = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9+/=_.~-]{32,}$")
_WORD_DIGITS = re.compile(r"^[a-z]{2,16}\d{1,4}$")
_TITLE_WORD_DIGITS = re.compile(r"^[A-Z][a-z]{2,16}\d{1,4}$")


def _is_plain_word(v):
    """True for a plain single-case ASCII word (e.g. 'program', 'service', 'Password', 'EXCEPTION'):
    common log/config words that are not verifiable clear-text passwords."""
    return bool(v) and v.isascii() and v.isalpha() and (
        v.islower() or v.isupper() or (v[0].isupper() and v[1:].islower())
    )


def _is_code_or_const(v):
    """True for SCREAMING_SNAKE_CASE framework constants (e.g. NOT_LOGGING_PARAMETER), code expressions
    (os.getenv, process.env.PASS), or truncated function calls (get_secret().)."""
    return bool(_UPPER_SNAKE.match(v) or _CODE_EXPR.match(v) or _FUNC_CALL.match(v))


def is_noise_placeholder(value):
    """True for non-credential log-field noise (literals, auth schemes, plain single-case words, UPPER_SNAKE_CASE
    constants, wildcard/glob patterns, code expressions, pipe tokens, syntax garbage) that should never clutter the
    Credentials found table — while preserving verifiable redactions (********, REDACTED), hashes, key IDs, variable
    references (${DB_PASS}), tokens, and clear passwords."""
    v = str(value).strip("\"'`")
    if not v:
        return True
    if v.startswith("-----BEGIN") or _KEYID.match(v) or _PLACEHOLDERS.match(v):
        return False
    for rx, _ in (*_HASH, _REDACTED, _REDACT_WORD):
        if rx.match(v):
            return False
    if v.lower() in _LITERAL_WORDS or _AUTH_SCHEME_OR_ALG.match(v) or _SIGNED_HDR_CRED.match(v) or _RESOURCE_URI.match(v) or _WILDCARD.match(v):
        return True
    if _is_code_or_const(v):
        return True
    if v.startswith("|") or v.endswith("|") or v.count("|") >= 2:
        return True
    if not any(c.isalnum() for c in v):
        return True
    return _is_plain_word(v)


_NON_PASSWORD_FIELD = re.compile(
    r"(?i)(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?access[_-]?key|secretaccesskey|"
    r"secret[_-]?key|secretkey|signing[_-]?key|client[_-]?secret|"
    r"session[_-]?token|security[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|authorization|bearer)"
)


def verdict(value, *, for_account=False, fields=()):
    """(verdict, why) of a credential value as found."""
    v = str(value).strip("\"'`")
    if v.startswith("-----BEGIN"):
        return PRIVATE_KEY, "private key material"
    if _KEYID.match(v):
        return KEY_ID, "an access key ID: it names a key, it is not its secret"
    for rx, why in _HASH:
        if rx.match(v):
            return HASHED, why
    for rx, why in (_REDACTED, _REDACT_WORD):
        if rx.match(v):
            return REDACTED, why
    if _PLACEHOLDERS.match(v):
        return PLACEHOLDER, "a variable or format reference, not a value"
    if v.lower() in _LITERAL_WORDS or _AUTH_SCHEME_OR_ALG.match(v) or _SIGNED_HDR_CRED.match(v) or _RESOURCE_URI.match(v) or _WILDCARD.match(v):
        return PLACEHOLDER, "a literal, auth-scheme, wildcard pattern, resource URI, or signed-header parameter, not a credential value"
    if not for_account and _is_code_or_const(v):
        return PLACEHOLDER, "a code expression or symbolic constant (e.g. NOT_LOGGING_PARAMETER), not a credential value"
    if v.startswith("|") or v.endswith("|") or v.count("|") >= 2:
        return PLACEHOLDER, "pipe-delimited log tokens, not a credential value"
    if not any(c.isalnum() for c in v):
        return PLACEHOLDER, "syntax or escape characters only, not a credential value"
    if _CLOUD_SESSION_TOKEN.match(v) or _PRESIGNED.search(v):
        return TOKEN, "an ephemeral cloud / presigned session token; not a reusable human password"
    if _JWT.match(v) or _UUID.match(v) or _HEX_ID.match(v) or _ENCODED.match(v):
        return TOKEN, "a token, hex/trace ID, UUID, or encoded key, readable as written; not a password, so not searched on its own"
    if not for_account and len(v) > 80 and " " not in v:
        return TOKEN, "a long encoded token or session blob (>80 chars); not a human password"
    if not for_account and _is_plain_word(v):
        return PLACEHOLDER, "a plain single-case word, not a verifiable credential value"
    if not for_account and fields:
        fl = " ".join(str(f or "") for f in fields)
        if _NON_PASSWORD_FIELD.search(fl):
            return TOKEN, "an API key, access secret or token (not a human password, so not searched on its own)"
    return CLEAR, "readable as written: not a hash, a mask, a redaction word or a reference"


def cred_type(value, fields=(), verd=""):
    """Human-readable credential category for the Workspace Credentials table's Type column."""
    v = str(value or "").strip("\"'")
    fl = " ".join(str(f or "").lower() for f in (fields or ()))
    if verd == PRIVATE_KEY or v.startswith("-----BEGIN"):
        return "Private Key"
    if verd == KEY_ID or _KEYID.match(v):
        return "API Key ID"
    if verd == HASHED:
        return "Password Hash"
    if verd == REDACTED:
        return "Redacted"
    if verd == PLACEHOLDER:
        return "Placeholder"
    if (_CLOUD_SESSION_TOKEN.match(v) or _PRESIGNED.search(v)
            or any(k in fl for k in ("security_token", "session_token", "access_token", "refresh_token", "id_token"))):
        return "Session Token"
    if _JWT.match(v):
        return "JWT"
    if _UUID.match(v):
        return "UUID / ID"
    if any(k in fl for k in ("api_key", "api-key", "apikey", "access_key", "secret_access_key",
                             "secretaccesskey", "secret_key", "secretkey", "signing_key", "client_secret")):
        return "API Key"
    if verd == TOKEN or any(k in fl for k in ("authorization", "bearer", "token")):
        return "Token"
    return "Password"


def is_expandable_password(value, fields=(), verd="", *, min_len=6):
    """Single source of truth shared by cred_seeds and credential triage:
    True ONLY for genuine leaked human/service passwords (never API keys, cloud secret-access-keys,
    session tokens, plain single-case words, Word+Digits identifiers, or syntax garbage)."""
    v = str(value or "").strip()
    if len(v) < min_len or len(v) > 80:
        return False
    effective_verd = verd or verdict(v, fields=fields)[0]
    if effective_verd != CLEAR:
        return False
    if verdict(v, fields=fields)[0] != CLEAR:
        return False
    if cred_type(v, fields=fields, verd=effective_verd) != "Password":
        return False
    if re.search(r"\\+[rnt\"']|`", v):
        return False
    if v.startswith(("\\", "|")) or v.endswith(("\\", "|")) or "\\\\" in v or v.count("|") >= 2:
        return False
    if v.isascii() and v.isalpha():
        if v.islower() or v.isupper() or (v[0].isupper() and v[1:].islower()):
            return False
    if password_quality(v, verd=CLEAR, ctype="Password").get("code") == "identifier_like":
        return False
    return True


def shape(value):
    """Length and character classes ("10 characters: lower, upper, digits, symbols")."""
    v = str(value)
    cls = [n for n, ok in (("lower", any(c.islower() for c in v)), ("upper", any(c.isupper() for c in v)),
                           ("digits", any(c.isdigit() for c in v)),
                           ("symbols", any(not c.isalnum() for c in v))) if ok]
    return f"{len(v)} character{'' if len(v) == 1 else 's'}: {', '.join(cls) or 'none'}"


def password_quality(value, verd="", ctype=""):
    """Assess password strength/pattern for clear-text password candidates.
    Flags lowercase `<word><digits>` strings (e.g. `server1`, `node02`, `test123`) distinctly as
    `identifier_like` (`Word+Digits`) so analysts can quickly separate likely host/config identifiers
    or trivial weak passwords from real high-entropy secrets."""
    v = str(value or "").strip("\"'`")
    if not v:
        return {"code": "", "label": "", "detail": ""}
    eff_verd = verd or verdict(v)[0]
    eff_type = ctype or cred_type(v, (), eff_verd)
    if eff_verd != CLEAR or eff_type != "Password":
        return {"code": "", "label": "", "detail": ""}
    if _WORD_DIGITS.match(v):
        return {
            "code": "identifier_like",
            "label": "Word+Digits",
            "detail": "Lowercase word followed by digits — verify if real weak password or non-secret identifier",
        }
    classes = sum((
        any(c.islower() for c in v),
        any(c.isupper() for c in v),
        any(c.isdigit() for c in v),
        any(not c.isalnum() for c in v),
    ))
    uniq = len(set(v.lower()))
    if len(v) < 8:
        return {"code": "weak", "label": "Weak",
                "detail": f"Short ({len(v)} chars, {classes} class{'es' if classes != 1 else ''})"}
    if classes <= 1:
        return {"code": "weak", "label": "Weak", "detail": f"Single character class ({len(v)} chars)"}
    if uniq <= 3:
        return {"code": "weak", "label": "Weak", "detail": f"Repetitive characters ({len(v)} chars)"}
    if _TITLE_WORD_DIGITS.match(v):
        return {"code": "weak", "label": "Weak", "detail": "Capitalized word + digits (predictable pattern)"}
    if len(v) < 10 and classes <= 2:
        return {"code": "weak", "label": "Weak", "detail": f"{len(v)} chars with only {classes} character classes"}
    if ((len(v) >= 12 and classes >= 3) or (len(v) >= 16 and classes >= 2)) and len(set(v)) >= 6:
        return {"code": "strong", "label": "Strong", "detail": f"{len(v)} chars, {classes} character classes"}
    return {"code": "moderate", "label": "Moderate", "detail": f"{len(v)} chars, {classes} character classes"}


_USER_FIELD = re.compile(
    r"""(?i)(?:\b|(?<=\\[rnt]))(?:(?:target|subject|src|source|client|actor|auth|login|db|smtp|ftp|ssh|proxy)_?)?"""
    r"""(?:user(?:_?name)?|login|account|principal(?:_?id)?|upn|actor|email)["']?\s*[=:]\s*["']?"""
    r"""((?:(?!\\+(?:[rnt"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s"'`&,;{}\[\]()<>])+)"""
)
_ESC_BREAK = re.compile(r"\\+(?:[rnt]|u00(?:26|22|27|20|3[ce]|0[ad]|09))", re.I)
_NON_ACCOUNTS = frozenset({
    "pass", "passwd", "password", "pwd", "secret", "token", "key", "apikey", "api_key", "auth",
    "authorization", "bearer", "basic", "digest", "negotiate", "ntlm", "http", "https", "ftp", "ssh",
    "ldap", "ldaps", "null", "none", "nil", "true", "false", "undefined", "unknown", "empty", "n/a",
    "na", "nan", "redacted", "masked", "hidden", "anonymous",
})
_BAD_ACCT_CHARS = re.compile(r"""[`"'{}[\]()<>\s*]""")


def _clean_account(raw):
    """Validate and normalize an extracted account name: stop at escaped line breaks, collapse JSON-escaped
    domain backslashes (CORP\\\\jdoe -> CORP\\jdoe), and reject syntax/escape garbage, code expressions, or keywords."""
    v = _ESC_BREAK.split(str(raw or ""), 1)[0].strip()
    v = v.strip("\"'`\\:,;{}[]()<>")
    v = re.sub(r"\\{2,}", r"\\", v).strip("\\")
    if not v or not any(c.isalnum() for c in v) or _BAD_ACCT_CHARS.search(v):
        return ""
    if v.lower() in _NON_ACCOUNTS or _CODE_EXPR.match(v) or _UPPER_SNAKE.match(v):
        return ""
    if not pivot_graph.valid_entity("account", v):
        return ""
    if verdict(v, for_account=True)[0] != CLEAR:
        return ""
    return v


def _clean_value(raw, next_ch=""):
    """Trim JSON-escaped line breaks, trailing backticks, escape backslashes immediately preceding a quote,
    and unbalanced trailing JSON closers (}, ]) from an extracted credential candidate."""
    v = _ESC_BREAK.split(str(raw or ""), 1)[0]
    if next_ch in ('"', "'"):
        v = v.rstrip("\\")
    v = v.strip("`")
    while v and ((v.endswith("}") and v.count("}") > v.count("{"))
                 or (v.endswith("]") and v.count("]") > v.count("["))):
        v = v[:-1]
    return v.strip()


# sudo's working-directory column (#95), in the grammar families/unix.py reads:
#   [<syslog envelope naming sudo> | sudo[pid]: ] <invoker> : [<error> ; ] TTY=.. ; PWD=<dir> ; USER=.. ; COMMAND=..
# Its PWD (or CWD) before COMMAND= is a path, never a password. A record whose envelope names another program is
# never sudo's; one naming no program and without the sudo prefix counts only when its first column is TTY=. A PWD=
# after COMMAND= is the command's own text. A container runtime's JSON record is read through its log field only.
_SUDO_PREFIX = re.compile(r"\s*sudo(?:\[\d+\])?:\s+", re.I)
_SUDO_INVOKER = re.compile(r"\s*[^\s:;()]+\s*:\s")
_SUDO_COL = re.compile(r"\s*(TTY|PWD|CWD|USER|GROUP|TSID|ENV|CHROOT|ROLE|TYPE)=", re.I)


_LOG_KEY = re.compile(r'"log"\s*:\s*(?=")')


def _json_string_at(text, i):
    """(value, [the index in text of each of its characters, then of its closing quote]) of the JSON string literal
    opening at text[i], else None."""
    try:
        value, end = json.JSONDecoder().raw_decode(text, i)
    except ValueError:
        return None
    if not isinstance(value, str):
        return None
    at, j = [], i + 1
    while j < end - 1:
        at.append(j)
        if text[j] != "\\":
            j += 1
        elif text[j + 1] != "u":
            j += 2
        elif (0xD800 <= int(text[j + 2:j + 6], 16) < 0xDC00 and text[j + 6:j + 8] == "\\u"
              and 0xDC00 <= int(text[j + 8:j + 12], 16) < 0xE000):
            j += 12                                     # a surrogate pair is one character
        else:
            j += 6
    at.append(end - 1)
    return (value, at) if len(at) == len(value) + 1 else None


def _sudo_pwd_spans(text):
    """The (start, end) spans in text of a sudo record's working-directory values; [] for any other record."""
    from voyager.families.envelope import _container, envelope
    if text.startswith("{"):
        got = _container(text)
        if got is None:
            return []
        for km in _LOG_KEY.finditer(text):           # the spans of the log field's own value, in the wrapper's text
            lit = _json_string_at(text, km.end())
            if lit and lit[0].rstrip("\r\n") == got[0]:
                log, at = lit
                return [(at[a], at[b]) for a, b in _sudo_pwd_spans(log)]
        return []
    payload, head = envelope(text)
    if not text.endswith(payload):
        return []
    off = len(text) - len(payload)
    program = str((head or {}).get("program") or "").lower()
    if program and program != "sudo":
        return []
    marked = program == "sudo"
    pm = _SUDO_PREFIX.match(payload)
    pos = pm.end() if pm else 0
    marked = marked or bool(pm)
    m = _SUDO_INVOKER.match(payload, pos)
    if not m:
        return []
    line_end = payload.find("\n", m.end())
    line_end = len(payload) if line_end < 0 else line_end
    spans, first_col, a = [], None, m.end()
    while a < line_end:
        b = payload.find(";", a, line_end)
        b = line_end if b < 0 else b
        seg = payload[a:b]
        if seg.strip().startswith("COMMAND="):
            break
        km = _SUDO_COL.match(seg)
        if km:
            first_col = first_col or km.group(1).upper()
            if km.group(1).upper() in ("PWD", "CWD"):
                v = payload[a + km.end():b].strip()
                if v:
                    s = payload.index(v, a + km.end())
                    spans.append((off + s, off + s + len(v)))
        a = b + 1
    return spans if marked or first_col == "TTY" else []


def _account_near(text):
    """The account a record's user field names, unless that field holds no readable account (a hash, code call, or noise)."""
    for m in _USER_FIELD.finditer(text):
        if text[m.end(1):m.end(1) + 1] in ("(", "["):    # e.g. user=getenv(...) or environ[...] is code
            continue
        v = m.group(1)
        if verdict(v, for_account=True)[0] != CLEAR:
            continue
        if ":" in v:
            head, tail = v.split(":", 1)
            if tail and verdict(tail, for_account=True)[0] != CLEAR:
                continue
            v = head
        clean = _clean_account(v)
        if clean:
            return clean
    return ""


def collect_event(raw, *, decoded=False):
    """Collect final values before any display redaction; keep complete raw field spans out of decode walks."""
    from voyager.analyzers.anomalies import encoded
    from voyager.analyzers.incident import fields

    def collect_view(text):
        if not fields.encoded_fields_possible(text):
            return collect(text), text
        parts, found, end = [], [], 0
        for field in fields.sensitive_fields(text, _inc._SECRET):
            if not field.encoded_value:
                continue
            parts.extend((text[end:field.start], " "))
            end = field.end
            if field.value:
                name = "Authorization header" if field.key.lower() == "authorization" else f"{field.key} field"
                found.append({"value": field.value, "account": _account_near(text), "field": name})
        remaining = "".join((*parts, text[end:])) if parts else text
        return found + collect(encoded.url_text(remaining)), remaining

    found, remaining = collect_view(raw)
    yield from found
    if decoded:
        views = encoded.views(remaining)
        next(views)
        for view in views:
            yield from collect_view(view)[0]


def collect(text):
    """The credential values of an event text, in order: [{value, account, field}]. The same patterns mask() masks,
    read over the original text; where two overlap, the first (the most specific) wins."""
    text = str(text)
    out, taken = [], []
    taken.extend(_sudo_pwd_spans(text))

    def add(a, b, value, account, field, clean=True):
        if clean:
            nxt = text[b:b + 1] if b < len(text) else ""
            if nxt in ("(", "["):                        # e.g. password=get_secret(...) or environ[...] is code
                return
            value = _clean_value(value, nxt)
        account = _clean_account(account) if account else ""
        if not value or any(a < y and x < b for x, y in taken):
            return
        taken.append((a, b))
        out.append({"value": value, "account": account, "field": field, "at": a})

    for m in _inc._KEY.finditer(text):
        add(m.start(), m.end(), (m.group(1) + m.group(2) + m.group(3)).strip(), "", "private key block", clean=False)
    opt_spans, opt_exempt = pivot_graph.user_option_analysis(text)
    for a, b, user, secret, flag in opt_spans:
        add(a, b, secret, user, flag + " option")
    for m in pivot_graph.RE_USERINFO.finditer(text):
        user, _, pw = m.group(2).partition(":")
        if pw:
            a = m.start(2) + len(user) + 1
            add(a, a + len(pw), pw, user, "URL user information")
    for m in _inc._AUTHZ.finditer(text):
        add(m.start(2), m.end(2), m.group(2), "", "Authorization header")
    for m in _inc._USER_SECRET.finditer(text):
        if any(x <= m.start(2) and m.end(2) <= y for x, y in opt_exempt):
            continue
        head = m.group(1)
        raw_acct = re.sub(r"""(?i)^\b(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?""", "", head)[:-1]
        val = _clean_value(m.group(2), text[m.end(2):m.end(2) + 1])
        whole = raw_acct + ":" + val
        if _RESOURCE_URI.match(whole) or verdict(whole)[0] != CLEAR:   # cloud resource URI or hashed username
            taken.append((m.start(1) + len(head) - len(raw_acct) - 1, m.end(2)))
        else:
            acct = _clean_account(raw_acct)
            if acct and val:
                add(m.start(2), m.end(2), val, acct, "user field", clean=False)
    acct = None
    for m in _inc._SECRET.finditer(text):
        if acct is None:
            acct = _account_near(text)
        name = re.match(r"(?i)[a-z0-9_-]+", m.group(1)).group(0)
        field = "Authorization header" if name.lower() == "authorization" else f"{name} field"
        add(m.start(2), m.end(2), m.group(2), acct, field)
    for m in _inc._SCHEME.finditer(text):
        add(m.start(2), m.end(2), m.group(2), "", "Authorization scheme")
    for m in _inc._AKID.finditer(text):
        add(m.start(), m.end(), m.group(0), "", "access key ID", clean=False)
    out.sort(key=lambda c: c.pop("at"))
    return out
