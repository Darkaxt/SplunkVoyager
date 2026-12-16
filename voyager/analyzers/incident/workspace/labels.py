"""Entity types, key-entity names, K-placeholders and short text helpers shared by the workspace."""
import ipaddress
import re


_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HOST_RE = re.compile(r"^(?:[a-z][a-z0-9]*[-_]\d+|[a-z]{2,8}\d{1,3}|(?:srv|web|app|db|dc|mx|fw|gw|proxy|portal|sensor|vault|mail|backup|bastion|jump|node|host|vm)[a-z0-9_-]*)$", re.I)


def infer_type(value):
    """Infer a Maltego-style entity icon category for a free-text key entity value."""
    v = str(value or "").strip()
    if not v:
        return "keyword"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    low = v.lower()
    if low.startswith(("http://", "https://", "ftp://")) or ("/" in v and not v.startswith("\\")):
        return "url"
    if _EMAIL_RE.match(v):
        return "email"
    if "\\" in v:
        return "account"
    if _DOMAIN_RE.match(v):
        return "domain"
    if _HOST_RE.match(v):
        return "host"
    if " " in v or len(v) > 48:
        return "keyword"
    return "account"


def keys_named(value, low_keys):
    """The key entities a detection's value names: one value, or several joined (" | " for a finding shared by
    mapped values, " + " for a grouped pull), each compared whole."""
    return [v for v in (x.strip().lower() for x in str(value or "").replace(" + ", " | ").split(" | "))
            if v in low_keys]


_NUM_ARRAY_RE = re.compile(r"\[(?:\s*-?\d+(?:\.\d+)?\s*,){12,}[^\]]*\]")


def _clean_who_text(who):
    """Strip synthetic K## references from narrative 'who' phrases (e.g. 'password K121' -> 'mapped password')."""
    s = re.sub(r"\bpassword\s+of\s+([^,(]+?)\s*\(\s*K\d+\s*\)", r"password of \1", str(who or ""), flags=re.I)
    s = re.sub(r"\bpassword\s+K\d+\b", "mapped password", s, flags=re.I)
    return s


def _short_list(items, limit=3):
    items = [str(x) for x in (items or ()) if x]
    if not items:
        return ""
    head = ", ".join(items[:limit])
    return f"{head} (+{len(items) - limit} more)" if len(items) > limit else head


def _fmt_utc_short(t):
    if t is None:
        return ""
    from voyager.analyzers.anomalies.report import utc
    return str(utc(t))[:16] + " UTC"


_K_PLACEHOLDER_RE = re.compile(r"^(?:password(?:\s+of\s+.+?)?\s*\(?K\d+\)?|K\d+(?:\s*[·:-].*)?)$", re.I)
_K_IN_LABEL_RE = re.compile(r"\s*\(?\bK\d+\b\)?")


def _is_k_placeholder(val):
    return bool(_K_PLACEHOLDER_RE.match(str(val or "").strip()))
