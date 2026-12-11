"""Release 13.1 (L1): the credential values an event holds, each with a verdict the reader can check.

A masked "password=****" cannot be checked: a hash, a redaction or a variable reference reads the same (owner,
2026-12-11: "a security report must be able to validate that the afirmation is indeed valid"). So every value the
report masks is collected here from the event text, with the account the record names, the field that carried it
and a verdict with its reason. Only values in clear are leaks.
"""
import re

from voyager import pivot_graph
from voyager.analyzers import incident as _inc

CLEAR, HASHED, REDACTED, PLACEHOLDER, KEY_ID, PRIVATE_KEY, TOKEN = (
    "in clear", "hashed", "redacted", "placeholder", "key ID", "private key", "token")

_HASH = (
    # the body a digest is written as: hex, or base64 (a short or mixed word after "md5-" is a password)
    (re.compile(r"(?i)^(?:hmac-)?(?:md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-\d+|blake2\w*)[:$=-]"
                r"(?:[0-9a-f]{16,}|[A-Za-z0-9+/]{20,}={0,2})$"), "an algorithm-prefixed digest"),
    (re.compile(r"^\$(?:1|2[abxy]?|5|6|y|7|gy|argon2(?:id|i|d)|pbkdf2[\w-]*|scrypt|sha1|md5)\$"), "a crypt string"),
    (re.compile(r"(?i)^\{(?:SSHA\d*|SHA\d*|SMD5|MD5|CRYPT|PBKDF2[^}]*|ARGON2)\}\S+$"), "an LDAP-style hashed value"),
)
_REDACTED = (re.compile(r"^(?:\*+|•+|#+|x{3,}|X{3,})$"), "only mask characters")
_REDACT_WORD = (re.compile(r"(?i)^[\[<(]?(?:redacted|masked|hidden|removed|filtered|obfuscated|sanitized|censored"
                           r"|protected|not ?shown)[\]>)]?$"), "a redaction word")
_PLACEHOLDERS = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Za-z_]\w*%|\{\{[^}]*\}\}|%[sd]"
                           r"|<[A-Za-z_][\w-]*>|\?)$")
_KEYID = re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$")
# Release 14.2 (owner, 2026-12-11): a long value of an encoding alphabet with letters and digits (base64, hex, a JWT)
# is a token or key a program sends, not a password a person types; a passphrase of words has no digits
_JWT = re.compile(r"^eyJ[\w-]+\.[\w-]+\.[\w-]*$")
_ENCODED = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9+/=_.~-]{32,}$")


def verdict(value):
    """(verdict, why) of a credential value as found."""
    v = str(value).strip("\"'")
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
    if _JWT.match(v) or _ENCODED.match(v):
        return TOKEN, "a token or encoded key (a long value of letters and digits in an encoding alphabet), readable " \
                      "as written; not a password, so not searched on its own"
    return CLEAR, "readable as written: not a hash, a mask, a redaction word or a reference"


def shape(value):
    """Length and character classes ("10 characters: lower, upper, digits, symbols")."""
    v = str(value)
    cls = [n for n, ok in (("lower", any(c.islower() for c in v)), ("upper", any(c.isupper() for c in v)),
                           ("digits", any(c.isdigit() for c in v)),
                           ("symbols", any(not c.isalnum() for c in v))) if ok]
    return f"{len(v)} character{'' if len(v) == 1 else 's'}: {', '.join(cls) or 'none'}"


_USER_FIELD = re.compile(r"""(?i)\b(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?([^\s"'&,;]+)""")
_OPT = re.compile(r"""^(?:-u|--user)(?:\s+|=|,\s*)['"]?""")


def _account_near(text):
    """The account a record's user field names, unless that field holds no readable account (a hash)."""
    m = _USER_FIELD.search(text)
    if not m:
        return ""
    v = m.group(1)
    if verdict(v)[0] != CLEAR:
        return ""
    return v.split(":", 1)[0] if ":" in v and verdict(v.split(":", 1)[1])[0] == CLEAR else v


def collect(text):
    """The credential values of an event text, in order: [{value, account, field}]. The same patterns mask() masks,
    read over the original text; where two overlap, the first (the most specific) wins."""
    text = str(text)
    out, taken = [], []

    def add(a, b, value, account, field):
        if not value or any(a < y and x < b for x, y in taken):
            return
        taken.append((a, b))
        out.append({"value": value, "account": account, "field": field, "at": a})

    for m in _inc._KEY.finditer(text):
        add(m.start(), m.end(), (m.group(1) + m.group(2) + m.group(3)).strip(), "", "private key block")
    for m in pivot_graph.RE_USEROPT.finditer(text):
        opt = m.group(1)
        add(m.start(2), m.end(2), m.group(2), _OPT.sub("", opt).rstrip(":"),
            ("--user" if opt.startswith("--") else "-u") + " option")
    for m in pivot_graph.RE_USERINFO.finditer(text):
        user, _, pw = m.group(2).partition(":")
        if pw:
            a = m.start(2) + len(user) + 1
            add(a, a + len(pw), pw, user, "URL user information")
    for m in _inc._AUTHZ.finditer(text):
        add(m.start(2), m.end(2), m.group(2), "", "Authorization header")
    for m in _inc._USER_SECRET.finditer(text):
        head = m.group(1)
        acct = re.sub(r"""(?i)^\b(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?""", "", head)[:-1]
        whole = acct + ":" + m.group(2)
        if verdict(whole)[0] != CLEAR:         # "username":"hmac-sha256:<hex>" is a hashed account name, no secret
            taken.append((m.start(1) + len(head) - len(acct) - 1, m.end(2)))
        else:
            add(m.start(2), m.end(2), m.group(2), acct, "user field")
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
        add(m.start(), m.end(), m.group(0), "", "access key ID")
    out.sort(key=lambda c: c.pop("at"))
    return out
