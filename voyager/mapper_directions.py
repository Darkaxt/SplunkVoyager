"""Canonical direction extraction, KV role planning, and kind-family classification for voyager.mapper_store."""
from collections import defaultdict
import json
import re
import sys
import xml.etree.ElementTree as ET

# the canonical fields that say what an event does, first found first
ACTION_FIELDS = ("event_id", "method", "operation", "action", "program", "op", "audit_type")

# Generic canonical role field tuples across all source families (never uses Splunk's reporting host or account domain).
# One address pair per event: first explicit source -> first explicit destination; falls back to writer host/computer
# ONLY when an explicit source address exists AND no explicit destination exists (inbound event).
_CANON_SRC_ADDR_FIELDS = ("workstation", "client_host", "src_host", "src_ip", "client_ip", "original_client_ip")
_CANON_EXPLICIT_DST_FIELDS = ("dest_ip", "dst_ip", "server_ip", "server_host", "dst_host", "dest_host",
                              "target_server", "server", "original_server_ip")
_CANON_INBOUND_DST_FIELDS = ("computer", "host")
_CANON_ALL_DST_FIELDS = _CANON_EXPLICIT_DST_FIELDS + _CANON_INBOUND_DST_FIELDS


def _family_has_role_fields(fam) -> bool:
    """True when a family's canonical field schema can ever produce a canonical direction pair."""
    flds = set(getattr(fam, "fields", ()) or ())
    has_addr = any(k in flds for k in _CANON_SRC_ADDR_FIELDS) and any(k in flds for k in _CANON_ALL_DST_FIELDS)
    has_acct = ("subject_account" in flds and "target_account" in flds)
    has_mail = ("sender" in flds and "recipient" in flds)
    return has_addr or has_acct or has_mail


def _kv_key_regex(raw_key: str) -> re.Pattern:
    return re.compile(rf'(?i)(?:^|[\s,;]){re.escape(raw_key)}=(?:"([^"\n]*)"|\'([^\'\n]*)\'|([^\s,;]+))')


def _kv_extract_val(pat: re.Pattern, text: str) -> str:
    m = pat.search(text)
    if not m:
        return ""
    return (m.group(1) or m.group(2) or m.group(3) or "").strip().lower()


def _learn_kv_role_plan(pairs, dirs: list[tuple[str, str, str]]) -> list[tuple[re.Pattern, re.Pattern, str]] | None:
    """From one family-parsed KV event, map each emitted `(src, dst, role)` pair back to its exact
    raw key names so subsequent events with the same `(tag, sig)` can extract those exact fields
    without re-running full format detection, tokenization, and all-field normalization."""
    if not pairs or not dirs:
        return None
    val_to_keys: dict[str, list[str]] = defaultdict(list)
    for k, v in pairs:
        if k and v not in (None, ""):
            vl = str(v).strip().lower()
            if vl:
                val_to_keys[vl].append(str(k))
    plan: list[tuple[re.Pattern, re.Pattern, str]] = []
    for s_v, d_v, role_k in dirs:
        s_ks = val_to_keys.get(s_v)
        d_ks = val_to_keys.get(d_v)
        if not s_ks or not d_ks:
            return None
        plan.append((_kv_key_regex(s_ks[0]), _kv_key_regex(d_ks[0]), role_k))
    return plan if plan else None


def _qual_acct(acct: str, domain: str) -> str:
    a = str(acct or "").strip()
    d = str(domain or "").strip()
    if not a or a in ("-", "none", "null"):
        return ""
    if d and d not in ("-", "none", "null") and "\\" not in a and "@" not in a:
        return f"{d}\\{a}".lower()
    return a.lower()


def _first_canon_val(got: dict, field_names: tuple[str, ...]) -> str:
    for k in field_names:
        v = got.get(k)
        if v not in (None, ""):
            s = str(v).strip().lower()
            if s and s not in ("-", "none", "null"):
                return s
    return ""


def canonical_directions(got: dict | None) -> list[tuple[str, str, str]]:
    """Derive `(src_low, dst_low, role)` pairs strictly from a family parser's canonical role fields:
      - At most ONE address pair: first explicit source -> first explicit destination (falling back to
        `computer`/`host` ONLY when no explicit destination exists, i.e. inbound event; never `domain`).
      - Plus `subject_account -> target_account` and `sender -> recipient` when both sides exist.
    Returns [] when the parsed event has no canonical role pair; NEVER uses Splunk's reporting host."""
    if not isinstance(got, dict) or not got:
        return []
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(s_raw: str, d_raw: str, role: str):
        sl = str(s_raw or "").strip().lower()
        dl = str(d_raw or "").strip().lower()
        if not sl or not dl or sl == dl or sl in ("-", "none", "null") or dl in ("-", "none", "null"):
            return
        k = (sl, dl, role)
        if k not in seen:
            seen.add(k)
            out.append(k)

    src_v = _first_canon_val(got, _CANON_SRC_ADDR_FIELDS)
    if src_v:
        dst_v = _first_canon_val(got, _CANON_EXPLICIT_DST_FIELDS)
        if not dst_v:
            dst_v = _first_canon_val(got, _CANON_INBOUND_DST_FIELDS)
        if dst_v:
            _add(src_v, dst_v, "src_to_dst")

    sa = _qual_acct(got.get("subject_account", ""), got.get("subject_domain", ""))
    ta = _qual_acct(got.get("target_account", ""), got.get("target_domain", ""))
    if sa and ta:
        _add(sa, ta, "subject_to_target")

    snd = str(got.get("sender") or "").strip()
    rcp = str(got.get("recipient") or "").strip()
    if snd and rcp:
        _add(snd, rcp, "sender_to_recipient")

    return out


def _is_malformed_structured(text: str) -> bool:
    """True when `text` looks like JSON or XML that failed to parse structurally."""
    if not text:
        return False
    c0 = text[0]
    if c0 == "{":
        try:
            json.loads(text)
        except ValueError:
            return True
    elif c0 == "<":
        try:
            ET.fromstring(text)
        except ET.ParseError:
            return True
    return False


def kind_family(raw, terms):
    """(family, role, action, fields JSON) of a kind's example event read by the families (spec R2), else None. The
    role is the first canonical field (in the family's order) whose value holds the key entity, spaced for a person
    ("target account"); the action the first of ACTION_FIELDS it has."""
    from voyager import families
    try:
        f, got = families.read({"_raw": raw})
    except Exception as e:      # a family's bug must not lose the pull: the kind stays, unread
        print(f"a family could not read a kind's example ({type(e).__name__}: {e}); it is left unread",
              file=sys.stderr)
        return None
    if f is None:
        return None
    _SENSITIVE_KIND_FIELDS = frozenset({"session", "external_session"})
    got = {k: ("****" if k in _SENSITIVE_KIND_FIELDS else str(v))
           for k, v in (got or {}).items() if v not in (None, "")}
    role = next((k.replace("_", " ") for k in f.fields if k in got
                 and any(var and var in got[k].lower() for _, var in terms)), "")
    action = next((got[k] for k in ACTION_FIELDS if got.get(k)), "")
    return f.name, role, action, json.dumps(got, sort_keys=True)
