"""Module 5, Cloud & SaaS Activity (docs/modules/cloud.md): a typed module (4i) over cloud control-plane and SaaS
admin audit records read through the App family.

It answers: who acted under which effective identity (user, role session, service principal) against which resource;
whether a console sign-in, role delegation, control-plane mutation, or SaaS mailbox/sharing/permission/consent change
succeeded, partially succeeded, failed, or had an unknown outcome; and whether an unambiguous earlier console sign-in
in the same caller tenant/account explains a later delegation's source address.

Records arrays (`Records: [...]`) are split into independent child observations in the existing pull pass without
reading wrapper metadata or cross-binding sibling fields, carrying the `child` index in checkable proof records. Raw
access keys, session IDs, and bearer/secret values are never retained: scoped identifiers use HMAC-SHA256 via
`scoped()`, sensitive parameters are masked by canonical parameter semantics, and all retained text passes through the
shared `incident.evidence.mask` / `pivot_graph` masker.

Semantics follow the pinned upstreams:
- ocsf/ocsf-schema 8f2d17b: events/application/api_activity.json, events/iam/{account_change,entity_management}.json
- elastic/integrations 3b8ed43: cloud control-plane audit, object-store Records arrays, and SaaS admin audit pipelines
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import tempfile
from bisect import bisect_left
from itertools import chain
from collections import defaultdict
from pathlib import Path

from voyager import common
from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.analyzers.base import Analyzer, record_text
from voyager.analyzers.incident import evidence as ev_mask
from voyager.families.base import SKIP
from voyager.families.envelope import envelope

_SEP = "\x1f"

# OCSF class_uids representing cloud control-plane API / IAM activity (excludes unrelated findings/network classes)
_OCSF_CLOUD_CLASSES = frozenset({6003, 3001, 3004, 3005, 3006})

# Order-independent structural prefilter & unread_hint covering ONLY:
# 1) Normalized OCSF cloud API / IAM activity (`class_uid` in _OCSF_CLOUD_CLASSES + `api: {...}`)
# 2) Native control-plane audit (`eventName` + `eventSource`)
# 3) SaaS admin audit (`CreationTime` + `Operation`)
SHAPE = "|".join((
    r'(?s:"class_uid"\s*:\s*(?:6003|3001|3004|3005|3006)\b(?=.*?"api"\s*:\s*\{)|"api"\s*:\s*\{(?=.*?"class_uid"\s*:\s*(?:6003|3001|3004|3005|3006)\b))',
    r'(?s:"eventName"\s*:(?=.*?"eventSource"\s*:)|"eventSource"\s*:(?=.*?"eventName"\s*:))',
    r'(?s:"CreationTime"\s*:(?=.*?"Operation"\s*:)|"Operation"\s*:(?=.*?"CreationTime"\s*:))',
))

_OUTCOME_WORDS = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "true": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "false": "failure",
    "partial": "partial", "partiallysucceeded": "partial", "partialsuccess": "partial",
    "unknown": "unknown", "other": "unknown",
}

_CONSOLE_OPS = frozenset({"consolesignin", "consolelogin", "console_signin", "console_login"})
_ROLE_ASSUME_OPS = frozenset({
    "assumerole", "assumerolewithwebidentity", "assumerolewithsaml",
    "switchrole", "impersonate", "impersonateserviceaccount",
})
_DELEGATION_OPS = _ROLE_ASSUME_OPS | frozenset({"getsessiontoken", "getfederationtoken"})
_ROLE_RESOURCE_TYPES = frozenset({"role", "iamrole", "assumedrole", "serviceaccount", "principal", "identity"})
_READ_PREFIXES = ("get", "read", "list", "describe", "head", "lookup", "search", "query", "view", "check", "fetch")
_CREATE_PREFIXES = ("create", "put", "add", "register", "new", "enable", "attach", "grant", "assign", "share", "invite")
_UPDATE_PREFIXES = ("update", "set", "modify", "change", "edit", "patch", "replace", "rotate", "reset")
_DELETE_PREFIXES = ("delete", "remove", "revoke", "disable", "detach", "terminate", "drop", "purge", "unbind")

_HIGH_RISK_WORDS = re.compile(
    r"(?:perm|role|policy|consent|share|sharing|mailbox|rule|forward|grant|admin|member|group|key|token|trust|access)",
    re.I,
)

# Closed per-family map of exact normalized complete operation names (case-folded, non-alphanumerics stripped)
# whose documented semantics establish a positive entitlement grant for a named recipient (#101).
# No verb or object word lists, no prefixes, no substrings, and no cross-family recipient fallbacks.
GRANT_FAMILIES = {
    # membership: MemberUserId / MemberId only
    "addmembertorole": "membership",
    "addmembertogroup": "membership",
    "addrolemember": "membership",
    "addgroupmember": "membership",
    "assignrole": "membership",
    # mailbox / recipient permission: Parameters User / Trustee + positive AccessRights, no Deny
    "addmailboxpermission": "mailbox_perm",
    "addrecipientpermission": "mailbox_perm",
    "grantpermission": "mailbox_perm",
    "grantaccess": "mailbox_perm",
    # folder permission: Parameters User + positive AccessRights, no Deny
    "addfolderpermissions": "folder_perm",
    # app role assignment / consent: principal Target (and consent scope/permission evidence for consent ops)
    "addapproleassignment": "app_consent",
    "grantconsent": "app_consent",
    "consenttoapplication": "app_consent",
    # sharing: TargetUserOrGroupName only (no anonymous/company scope)
    "createsharinglink": "sharing",
    "sharingset": "sharing",
    "addedtosecurelink": "sharing",
    "sharefile": "sharing",
    # invitation accepted: invitee only when the same record also names it as the accepter
    "sharinginvitationaccepted": "invitation_accepted",
}
GRANT_OPS = frozenset(GRANT_FAMILIES)
_ANON_RECIPIENTS = frozenset({
    "anonymous", "anyone", "everyone", "public", "company", "organization", "org",
    "tenant", "all", "allusers", "anyonewithlink",
})
_RECIPIENT_TARGET_TYPES = frozenset({
    "user", "group", "member", "principal", "service", "serviceprincipal",
    "application", "app", "grantee",
})
_RIGHTS_ATTR_KEYS = frozenset({"accessrights", "rights", "permission", "permissions"})
_CONSENT_ATTR_KEYS = frozenset({"permission", "permissions", "scope", "scopes", "consent"})
_ENTITLEMENT_ATTR_KEYS = _RIGHTS_ATTR_KEYS | _CONSENT_ATTR_KEYS | frozenset({"effect", "action"})
_NEGATIVE_ENTITLEMENT = frozenset({
    "deny", "denied", "remove", "removed", "revoke", "revoked", "none", "noaccess", "block", "blocked", "empty",
})
_DENY_VALUE_RE = re.compile(r"\b(?:deny|denied|remove|removed|revoke|revoked|none|noaccess|block|blocked)\b", re.I)

# Semantic sensitive parameter/property matcher applied after stripping separators & lowercasing (A3 #102):
# catches ClientSecret, AccessToken, RefreshToken, ApiKey, PrivateKey, SessionId, session_uid, etc. in any case style.
_SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:w(?:or)?d)?|pwd|secret|token|apikey|accesskey|privatekey|signingkey|masterkey|"
    r"credential|cred|authorization|bearer|cookie|session(?:id|uid|key|token|cookie|secret|handle)?|"
    r"clientkey|sharedkey|connectionstring|sas)",
    re.I,
)
_KEY_SEP_RE = re.compile(r"[^a-z0-9]+")


def _obj(v) -> dict:
    return v if isinstance(v, dict) else {}


def _str(v):
    if isinstance(v, str) and (s := v.strip()) and s.lower() not in SKIP:
        return s
    return None


def _mask(v):
    """Mask any retained text strictly through the shared incident/pivot_graph masker."""
    s = _str(v)
    return ev_mask.mask(s) if s is not None else None


def _is_sensitive_key(name: str | None) -> bool:
    if not name:
        return False
    canon = _KEY_SEP_RE.sub("", name.lower())
    return bool(_SENSITIVE_KEY_RE.search(canon))


def _ip(v):
    s = _str(v)
    if not s:
        return None
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return None


def _bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _outcome(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return "success" if v == 1 else "failure" if v == 2 else "unknown" if v in (0, 99) else None
    if isinstance(v, str):
        return _OUTCOME_WORDS.get(v.strip().lower().replace("_", "").replace("-", "").replace(" ", ""))
    return None


def _resolve_outcome(err, *values) -> str:
    """Resolve outcome across all status fields; conflicting signals resolve to failure/partial/unknown, never success."""
    if err:
        return "failure"
    seen = {o for v in values if (o := _outcome(v)) is not None}
    if not seen:
        return "unknown"
    if "failure" in seen:
        return "failure"
    if "partial" in seen:
        return "partial"
    if len(seen) > 1:
        return "unknown"
    return next(iter(seen))


def _epoch(native_time, fallback):
    if native_time:
        t = common.to_epoch(native_time)
        if t is not None and t > 1e8:
            return t
    return fallback


def _actor_kind(raw_kind: str | None) -> str:
    low = (raw_kind or "").strip().lower().replace("_", "").replace("-", "").replace(" ", "")
    if not low:
        return "unknown"
    if "role" in low or "assumed" in low or "federat" in low:
        return "role_session"
    if "service" in low or "app" in low or "workload" in low or "machine" in low:
        return "service"
    if "user" in low or "root" in low or "human" in low or "person" in low or "account" in low:
        return "user"
    return "unknown"


def _activity(op: str, ocsf_activity=None) -> str:
    if isinstance(ocsf_activity, int):
        mapped = {1: "Create", 2: "Read", 3: "Update", 4: "Delete", 5: "List"}
        if ocsf_activity in mapped:
            return mapped[ocsf_activity]
    low = (op or "").strip().lower()
    compact = low.replace("_", "").replace("-", "")
    if compact in _CONSOLE_OPS:
        return "SignIn"
    if compact in _DELEGATION_OPS or compact.startswith("assumerole"):
        return "Delegation"
    if low.startswith("list"):
        return "List"
    if low.startswith(_READ_PREFIXES):
        return "Read"
    if low.startswith(_DELETE_PREFIXES):
        return "Delete"
    if low.startswith(_CREATE_PREFIXES):
        return "Create"
    if low.startswith(_UPDATE_PREFIXES):
        return "Update"
    return "Other"


def _is_console(op: str, service: str | None) -> bool:
    compact = (op or "").strip().lower().replace("_", "").replace("-", "")
    if compact in _CONSOLE_OPS:
        return True
    svc = (service or "").lower()
    return svc.startswith("console.") and ("signin" in compact or "login" in compact)


def _is_delegation(op: str) -> bool:
    compact = (op or "").strip().lower().replace("_", "").replace("-", "")
    return compact in _DELEGATION_OPS or compact.startswith("assumerole")


def _is_role_assumption(op: str | None) -> bool:
    compact = (op or "").strip().lower().replace("_", "").replace("-", "")
    return compact in _ROLE_ASSUME_OPS or compact.startswith("assumerole")


def _is_role_target(b: dict) -> bool:
    """A1 (#100): require an actual role/principal target before emitting assumed-role."""
    target = b.get("resource_name") or b.get("resource_id") or ""
    if not target:
        return False
    rt = (b.get("resource_type") or "").strip().lower().replace("_", "").replace("-", "").replace(":", "").replace(" ", "")
    if rt:
        return rt in _ROLE_RESOURCE_TYPES or "role" in rt or "serviceaccount" in rt
    low = target.lower()
    return ":role/" in low or "/roles/" in low or low.startswith("role:")


def _is_saas_grant(op: str | None) -> bool:
    return bool(op) and _KEY_SEP_RE.sub("", op.lower()) in GRANT_OPS


def _norm_attr_values(raw) -> list:
    """Normalize a grant attribute value: preserve bools, convert 'true'/'false', flatten lists and
    JSON-ish list strings, and treat empty / '[]' / '{}' / SKIP placeholders as empty."""
    if raw is None:
        return []
    if isinstance(raw, bool):
        return [raw]
    if isinstance(raw, (list, tuple)):
        out: list = []
        for item in raw:
            out.extend(_norm_attr_values(item))
        return out
    if isinstance(raw, (int, float)):
        return [str(raw)]
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.lower() in SKIP:
            return []
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                return _norm_attr_values(parsed)
            inner = s[1:-1].strip()
            return _norm_attr_values([p.strip().strip("\"'") for p in inner.split(",")]) if inner else []
        if s.startswith("{") and s.endswith("}") and not s[1:-1].strip():
            return []
        low = s.lower()
        if low == "true":
            return [True]
        if low == "false":
            return [False]
        return [s]
    return []


def _grant_attrs(ev: dict) -> dict[str, list]:
    """Single helper flattening all supported SaaS attribute containers into one case-folded name -> values map:
    top-level keys, Parameters (dict or list of Name/Value), and ModifiedProperties (list of Name/NewValue)."""
    attrs: dict[str, list] = defaultdict(list)

    def add(name, raw_val):
        k = _str(name)
        if not k:
            return
        vals = _norm_attr_values(raw_val)
        if not vals:
            return
        kl = k.lower()
        attrs[kl].extend(vals)
        if "." in kl:
            suffix = kl.rsplit(".", 1)[-1]
            if suffix:
                attrs[suffix].extend(vals)

    for k, v in ev.items():
        if k in ("Parameters", "ModifiedProperties", "Target", "Actor"):
            continue
        add(k, v)
    params = ev.get("Parameters")
    if isinstance(params, dict):
        for k, v in params.items():
            add(k, v)
    elif isinstance(params, list):
        for p in params:
            if isinstance(p, dict):
                add(p.get("Name"), p.get("Value"))
    if isinstance(ev.get("ModifiedProperties"), list):
        for prop in ev["ModifiedProperties"]:
            if isinstance(prop, dict):
                add(prop.get("Name"), prop.get("NewValue"))
    return attrs


def _param_first(ev: dict, names: tuple[str, ...]) -> str | None:
    """Read the first normalized string value for one of `names` strictly from `ev['Parameters']` (dict or list)."""
    params = ev.get("Parameters")
    want = {n.lower() for n in names}
    if isinstance(params, dict):
        for k, v in params.items():
            if str(k).strip().lower() in want:
                vals = [x for x in _norm_attr_values(v) if isinstance(x, str)]
                if vals:
                    return _mask(vals[0])
    elif isinstance(params, list):
        for p in params:
            if isinstance(p, dict) and (_str(p.get("Name")) or "").lower() in want:
                vals = [x for x in _norm_attr_values(p.get("Value")) if isinstance(x, str)]
                if vals:
                    return _mask(vals[0])
    return None


def _is_truthy(val) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return False


def _is_negative_entitlement(val) -> bool:
    if isinstance(val, bool):
        return not val
    if isinstance(val, str):
        compact = _KEY_SEP_RE.sub("", val.lower())
        return not compact or compact in _NEGATIVE_ENTITLEMENT or bool(_DENY_VALUE_RE.search(val))
    return True


def _has_deny_veto(attrs: dict[str, list]) -> bool:
    """Any truthy Deny attribute or any negative rights/permission/scope/effect/action value vetoes a grant (#101)."""
    if any(_is_truthy(v) for v in attrs.get("deny", ())):
        return True
    for key in _ENTITLEMENT_ATTR_KEYS:
        if any(_is_negative_entitlement(v) for v in attrs.get(key, ())):
            return True
    return False


def _has_positive_attr(attrs: dict[str, list], keys: frozenset[str]) -> bool:
    """True when at least one non-empty value outside the negative set is present under `keys`."""
    for key in keys:
        for val in attrs.get(key, ()):
            if isinstance(val, str) and not _is_negative_entitlement(val):
                return True
    return False


def _extract_grant_recipient(ev: dict, op: str | None, actor: str | None) -> str | None:
    """Per-family recipient and positive-entitlement extractor (#101): reads ONLY the operation's own family
    recipient field (never falling back to another family's field), checks deny veto and positive rights/scope
    exclusively through `_grant_attrs(ev)`."""
    op_norm = _KEY_SEP_RE.sub("", (op or "").lower())
    family = GRANT_FAMILIES.get(op_norm)
    if not family:
        return None

    attrs = _grant_attrs(ev)
    if _has_deny_veto(attrs):
        return None

    cand = None
    if family == "membership":
        cand = _mask(ev.get("MemberUserId")) or _mask(ev.get("MemberId"))
    elif family == "mailbox_perm":
        if not _has_positive_attr(attrs, _RIGHTS_ATTR_KEYS):
            return None
        cand = _param_first(ev, ("user", "trustee"))
    elif family == "folder_perm":
        if not _has_positive_attr(attrs, _RIGHTS_ATTR_KEYS):
            return None
        cand = _param_first(ev, ("user",)) or _mask(ev.get("User"))
    elif family == "app_consent":
        if op_norm in ("grantconsent", "consenttoapplication") and not _has_positive_attr(attrs, _CONSENT_ATTR_KEYS):
            return None
        if isinstance(ev.get("Target"), list):
            for item in ev["Target"]:
                if not isinstance(item, dict):
                    continue
                ttype = _KEY_SEP_RE.sub("", (_str(item.get("Type")) or "").lower())
                if ttype in _RECIPIENT_TARGET_TYPES and (tid := _mask(item.get("ID"))):
                    cand = tid
                    break
    elif family == "sharing":
        for sk in ("sharinglinkscope", "linkscope", "scope"):
            for sv in attrs.get(sk, ()):
                if isinstance(sv, str) and _KEY_SEP_RE.sub("", sv.lower()) in _ANON_RECIPIENTS:
                    return None
        cand = _mask(ev.get("TargetUserOrGroupName"))
    elif family == "invitation_accepted":
        invitee = _mask(ev.get("InvitedUser")) or _mask(ev.get("TargetUserOrGroupName"))
        accepter = _mask(ev.get("AcceptedBy"))
        if invitee and accepter and invitee.lower() == accepter.lower():
            cand = invitee

    if not cand:
        return None
    if _KEY_SEP_RE.sub("", cand.lower()) in _ANON_RECIPIENTS:
        return None
    if actor and cand.lower() == actor.lower():
        return None
    return cand


def _child_rec_key(r, child_idx: int, ev: dict) -> str:
    canon = json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    raw = _SEP.join((r["idx"], r["st"], r["host"], str(child_idx), canon))
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _proof(what, rows):
    by = {}
    for o in rows:
        b = o["body"]
        g = by.setdefault((b["idx"], b["st"]), {"recs": set(), "times": [], "refs": set()})
        g["recs"].add((b["rec"], b["t"], o["occ"]))
        g["times"].append(b["t"])
        g["refs"].update(o["refs"])
    return [
        {
            "what": what,
            "source": f"{idx} · {st}" if idx and st else (st or idx),
            "count": len(g["recs"]),
            "t0": min(g["times"]),
            "t1": max(g["times"]),
            "records": [{"eid": e, "ref": ref, "child": c} for e, ref, c in sorted(g["refs"]) if ref],
        }
        for (idx, st), g in sorted(by.items())
    ]


class Cloud(Analyzer):
    name = "cloud"
    title = "Cloud & SaaS Activity"
    description = "cloud console sign-ins, role delegations, control-plane API changes, and SaaS admin activity"
    listed = False
    consumes = {"app": None}
    keeps = ("cloud_api", "cloud_console", "saas_admin")
    prefilter = SHAPE
    unread_hint = SHAPE
    lacking = "without a valid cloud control-plane or SaaS audit record"

    def _scoped(self, con, scope, kind, value):
        s = _str(value)
        if not s:
            return None
        return self.scoped(con, kind, _SEP.join((*scope, s)))

    def _extract_ocsf(self, ev: dict, child_idx: int, con, r):
        if ev.get("class_uid") not in _OCSF_CLOUD_CLASSES or not isinstance(ev.get("api"), dict):
            return None
        api = ev["api"]
        op = _mask(api.get("operation"))
        if not op:
            return "lacking"
        service = _mask(_obj(api.get("service")).get("name"))
        actor_obj = _obj(ev.get("actor"))
        user_obj = _obj(actor_obj.get("user"))
        sess_obj = _obj(actor_obj.get("session"))
        resp = _obj(api.get("response"))
        resp_data = _obj(resp.get("data"))
        req = _obj(api.get("request"))
        cloud = _obj(ev.get("cloud"))
        scope = (r["idx"], r["st"])

        actor = _mask(user_obj.get("name")) or _mask(user_obj.get("uid"))
        akind = _actor_kind(_str(user_obj.get("type")))
        invoking = _mask(actor_obj.get("invoked_by"))
        source_ip = _ip(_obj(ev.get("src_endpoint")).get("ip"))
        if not (actor or invoking or source_ip):
            return "lacking"

        raw_cred = _str(user_obj.get("credential_uid")) or _str(sess_obj.get("credential_uid"))
        raw_sess = _str(sess_obj.get("uid"))
        cred_ref = self._scoped(con, scope, "cred", raw_cred)
        sess_ref = self._scoped(con, scope, "session", raw_sess)
        mfa = _bool(sess_obj.get("is_mfa"))

        err = _mask(resp.get("error"))
        outcome = _resolve_outcome(err, ev.get("status_id"), ev.get("status"), resp_data.get("result"), resp_data.get("status"))

        res_list = ev.get("resources")
        res0 = _obj(res_list[0]) if isinstance(res_list, list) and res_list else {}
        res_type = _mask(res0.get("type"))
        res_id = _mask(res0.get("uid"))
        res_name = _mask(res0.get("name"))
        req_params = _obj(req.get("parameters"))
        if not res_name and (role_p := _mask(req_params.get("role")) or _mask(req_params.get("roleArn"))
                             or _mask(req_params.get("roleName"))):
            res_name = role_p
            if not res_type:
                res_type = "role"

        # A1 (#100): require positive issuer/source-actor evidence on actor/session; NEVER treat target resource as issuer
        sess_issuer = (_mask(sess_obj.get("issuer"))
                       or _mask(_obj(sess_obj.get("session_issuer")).get("name"))
                       or _mask(_obj(sess_obj.get("session_issuer")).get("uid")))
        src_actor = _mask(sess_obj.get("source_identity")) or _mask(user_obj.get("source_identity"))
        delegation = None
        if sess_issuer or src_actor:
            delegation = {
                "session_issuer": sess_issuer,
                "source_actor": src_actor,
                "effective_principal": actor,
            }

        native_time = _str(ev.get("time_dt"))
        t = _epoch(native_time, r["t"])
        kind = "cloud_console" if _is_console(op, service) else "cloud_api"
        req_id = _mask(req.get("uid"))
        region = _mask(cloud.get("region")) or _mask(ev.get("region"))
        account = _mask(_obj(cloud.get("account")).get("uid")) or _mask(_obj(cloud.get("account")).get("name"))
        caller_account = (
            _mask(_obj(user_obj.get("account")).get("uid"))
            or _mask(_obj(user_obj.get("account")).get("name"))
            or account
        )
        tenant = _mask(_obj(cloud.get("org")).get("uid")) or _mask(_obj(cloud.get("org")).get("name"))
        ua = _mask(_obj(ev.get("http_request")).get("user_agent"))

        body = {
            "t": t, "time": native_time, "idx": r["idx"], "st": r["st"], "host": r["host"],
            "child": child_idx, "rec": _child_rec_key(r, child_idx, ev),
            "request_id": req_id, "actor": actor, "actor_kind": akind,
            "invoking_service": invoking, "delegation": delegation,
            "credential_ref": cred_ref, "session_ref": sess_ref, "mfa": mfa,
            "operation": op, "service": service, "activity": _activity(op, ev.get("activity_id")),
            "resource_type": res_type, "resource_id": res_id, "resource_name": res_name,
            "change": None, "region": region, "tenant": tenant, "account": account,
            "caller_account": caller_account,
            "source_ip": source_ip, "user_agent": ua, "outcome": outcome, "error_code": err,
        }
        keys = {
            "principal": actor.lower() if actor else None,
            "session": sess_ref,
            "request": self._scoped(con, scope, "request", req_id),
            "object": self._scoped(con, scope, "object", res_id or res_name),
        }
        return kind, body, keys

    def _extract_native(self, ev: dict, child_idx: int, con, r):
        op = _mask(ev.get("eventName"))
        service = _mask(ev.get("eventSource"))
        if not (op and service and ("eventTime" in ev or isinstance(ev.get("userIdentity"), dict))):
            return None
        uid = _obj(ev.get("userIdentity"))
        sctx = _obj(uid.get("sessionContext"))
        issuer = _obj(sctx.get("sessionIssuer"))
        attrs = _obj(sctx.get("attributes"))
        resp = _obj(ev.get("responseElements"))
        reqp = _obj(ev.get("requestParameters"))
        scope = (r["idx"], r["st"])

        issuer_name = _mask(issuer.get("userName"))
        source_actor = _mask(sctx.get("sourceIdentity"))
        direct_user = _mask(uid.get("userName"))
        principal_id = _mask(uid.get("principalId"))
        actor = direct_user or source_actor or issuer_name or principal_id
        akind = _actor_kind(_str(uid.get("type")))
        invoking = _mask(uid.get("invokedBy"))
        source_ip = _ip(ev.get("sourceIPAddress"))
        if not (actor or invoking or source_ip):
            return "lacking"

        # Positive issuer/source-actor evidence only; invoking service alone is never a delegation chain.
        delegation = None
        if issuer_name or source_actor:
            delegation = {
                "session_issuer": issuer_name,
                "source_actor": source_actor,
                "effective_principal": principal_id or actor,
            }

        cred_ref = self._scoped(con, scope, "cred", _str(uid.get("accessKeyId")))
        sess_ref = self._scoped(con, scope, "session", _str(sctx.get("sessionId")) or _str(ev.get("sessionId")))
        mfa = _bool(attrs.get("mfaAuthenticated"))

        err = _mask(_str(ev.get("errorCode")) or _str(ev.get("errorMessage")))
        outcome = _resolve_outcome(err, resp.get("result"), resp.get("status"), resp.get("outcome"), resp.get(op))

        res_list = ev.get("resources")
        res0 = (_obj(res_list[0]) if isinstance(res_list, list) and res_list
                else _obj(reqp.get("resource")) or _obj(resp.get("resource")))
        res_type = _mask(res0.get("type"))
        res_id = _mask(_str(res0.get("id")) or _str(res0.get("uid")) or _str(res0.get("ARN")))
        res_name = _mask(_str(res0.get("name")) or _str(_obj(resp.get("resource")).get("name"))
                         or _str(reqp.get("name")) or _str(resp.get("name")))
        if not res_name and (role_p := _mask(reqp.get("roleArn")) or _mask(reqp.get("roleName"))
                             or _mask(reqp.get("role"))):
            res_name = role_p
            if not res_type:
                res_type = "role"

        native_time = _str(ev.get("eventTime"))
        t = _epoch(native_time, r["t"])
        kind = "cloud_console" if _is_console(op, service) else "cloud_api"
        req_id = _mask(_str(ev.get("requestID")) or _str(ev.get("eventID")))
        region = _mask(ev.get("region"))
        account = _mask(ev.get("recipientAccountId")) or _mask(uid.get("accountId"))
        caller_account = _mask(uid.get("accountId")) or account
        ua = _mask(ev.get("userAgent"))

        body = {
            "t": t, "time": native_time, "idx": r["idx"], "st": r["st"], "host": r["host"],
            "child": child_idx, "rec": _child_rec_key(r, child_idx, ev),
            "request_id": req_id, "actor": actor, "actor_kind": akind,
            "invoking_service": invoking, "delegation": delegation,
            "credential_ref": cred_ref, "session_ref": sess_ref, "mfa": mfa,
            "operation": op, "service": service, "activity": _activity(op),
            "resource_type": res_type, "resource_id": res_id, "resource_name": res_name,
            "change": None, "region": region, "tenant": None, "account": account,
            "caller_account": caller_account,
            "source_ip": source_ip, "user_agent": ua, "outcome": outcome, "error_code": err,
        }
        keys = {
            "principal": actor.lower() if actor else None,
            "session": sess_ref,
            "request": self._scoped(con, scope, "request", req_id),
            "object": self._scoped(con, scope, "object", res_id or res_name),
        }
        return kind, body, keys

    def _extract_saas(self, ev: dict, child_idx: int, con, r):
        native_time = _str(ev.get("CreationTime"))
        op = _mask(ev.get("Operation"))
        workload = _mask(ev.get("Workload"))
        tenant = _mask(ev.get("OrganizationId"))
        if not (native_time and op and (workload or tenant)):
            return None
        scope = (r["idx"], r["st"])
        actor = _mask(ev.get("UserId"))
        actor_kind = "user" if actor else "unknown"
        if isinstance(ev.get("Actor"), list):
            for a in ev["Actor"]:
                if isinstance(a, dict) and (aid := _mask(a.get("ID"))):
                    actor = actor or aid
                    if atype := _str(a.get("Type")):
                        actor_kind = _actor_kind(atype)
                    break
        source_ip = (_ip(ev.get("SourceAddress"))
                     or _ip(ev.get("ClientIP"))
                     or _ip(ev.get("ClientIPAddress")))
        if not (actor or source_ip):
            return "lacking"

        res_id = _mask(ev.get("ObjectId"))
        grantee = _extract_grant_recipient(ev, op, actor)

        old_role = new_role = granted_perm = None
        if isinstance(ev.get("ModifiedProperties"), list):
            for prop in ev["ModifiedProperties"]:
                if not isinstance(prop, dict):
                    continue
                pname = (_str(prop.get("Name")) or "")
                if _is_sensitive_key(pname):
                    continue
                plow = pname.lower()
                if plow == "role" or plow.endswith(".role"):
                    old_role = old_role or _mask(prop.get("OldValue"))
                    new_role = new_role or _mask(prop.get("NewValue"))
                elif "permission" in plow or "scope" in plow or "consent" in plow:
                    granted_perm = granted_perm or _mask(prop.get("NewValue"))

        params = []
        if isinstance(ev.get("Parameters"), list):
            for p in ev["Parameters"]:
                if not isinstance(p, dict):
                    continue
                pk = _mask(p.get("Name"))
                pv = _str(p.get("Value"))
                if not (pk and pv):
                    continue
                if _is_sensitive_key(pk):
                    params.append(f"{pk}=****")
                else:
                    params.append(ev_mask.mask(f"{pk}={pv}"))

        change = {}
        if grantee:
            change["grantee"] = grantee
        if old_role or new_role:
            change["old_role"] = old_role
            change["new_role"] = new_role
        if granted_perm:
            change["granted_permission"] = granted_perm
        if params:
            change["params"] = params

        outcome = _resolve_outcome(None, ev.get("ResultStatus"))
        err = _mask(ev.get("ResultReason")) if outcome == "failure" else None
        req_id = _mask(ev.get("Id"))
        t = _epoch(native_time, r["t"])

        body = {
            "t": t, "time": native_time, "idx": r["idx"], "st": r["st"], "host": r["host"],
            "child": child_idx, "rec": _child_rec_key(r, child_idx, ev),
            "request_id": req_id, "actor": actor, "actor_kind": actor_kind,
            "invoking_service": None, "delegation": None,
            "credential_ref": None, "session_ref": None, "mfa": None,
            "operation": op, "service": workload, "activity": _activity(op),
            "resource_type": workload, "resource_id": res_id, "resource_name": None,
            "change": change or None, "region": None, "tenant": tenant, "account": None,
            "caller_account": None,
            "source_ip": source_ip, "user_agent": _mask(ev.get("UserAgent")),
            "outcome": outcome, "error_code": err,
        }
        keys = {
            "principal": actor.lower() if actor else None,
            "session": None,
            "request": self._scoped(con, scope, "request", req_id),
            "object": self._scoped(con, scope, "object", res_id),
        }
        return "saas_admin", body, keys

    def _extract_one(self, ev: dict, child_idx: int, con, r):
        for fn in (self._extract_ocsf, self._extract_native, self._extract_saas):
            got = fn(ev, child_idx, con, r)
            if got is not None:
                return got
        return None

    def observe(self, con, run, r):
        text = record_text(r)
        if not text or len(text) > MAX_TEXT:
            return "oversized" if text and len(text) > MAX_TEXT else False
        payload, _ = envelope(text)
        payload = payload.strip()
        if not payload.startswith("{"):
            return False
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError):
            return "lacking"
        if not isinstance(obj, dict):
            return "lacking"

        # Records batch: split independently per child; never read wrapper metadata or cross-bind siblings.
        if isinstance(obj.get("Records"), list):
            kept = 0
            lacking = False
            for idx, child in enumerate(obj["Records"]):
                if not isinstance(child, dict):
                    lacking = True
                    continue
                got = self._extract_one(child, idx, con, r)
                if isinstance(got, tuple):
                    kind, body, keys = got
                    self.keep(con, run, r, kind, body, keys)
                    kept += 1
                else:
                    lacking = True
            if lacking:
                return "lacking"
            return bool(kept) or "lacking"

        got = self._extract_one(obj, 0, con, r)
        if got is None:
            return False
        if isinstance(got, str):
            return got
        kind, body, keys = got
        self.keep(con, run, r, kind, body, keys)
        return True

    def _iter_dedup(self, entities_dir, *, kind=None, skip_routine_reads=False, only_confirmed_facts=False):
        """Disk-backed bounded deduplication stream (A4 #103): merges plain/Base64/URL proof refs (including child
        index) without materialising all observations in memory, immediately filtering routine reads or non-fact rows."""
        obs = iter(self.observations(entities_dir, kind=kind))
        first = next(obs, None)
        if first is None:                # no observation: no scratch store is made (a case without cloud records)
            return
        scratch = Path(entities_dir) / ".scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sv-cloud-dedup-", dir=scratch) as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "dedup.db"))
            db.execute("PRAGMA temp_store = FILE")
            try:
                db.executescript(
                    "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, rec TEXT, t REAL, body TEXT);"
                    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
                    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, child INTEGER NOT NULL, PRIMARY KEY (k, eid, ref, child));"
                    "CREATE INDEX grp_ord ON grp(t, kind, rec);"
                )
                for o in chain((first,), obs):
                    okind = o["kind"]
                    b = o["body"]
                    if skip_routine_reads and okind != "cloud_console":
                        if okind == "cloud_api" and not _is_delegation(b["operation"]):
                            if b["activity"] in ("Read", "List") and b["outcome"] != "failure":
                                continue
                        elif okind == "saas_admin":
                            if b["activity"] in ("Read", "List") and b["outcome"] != "failure":
                                continue
                    if only_confirmed_facts:
                        if b["outcome"] != "success" or not b["actor"]:
                            continue
                        if okind == "cloud_console" and not b["source_ip"]:
                            continue
                        if okind == "cloud_api" and not (_is_role_assumption(b["operation"]) and _is_role_target(b)):
                            continue
                        if okind == "saas_admin" and not (_is_saas_grant(b["operation"]) and (b.get("change") or {}).get("grantee")):
                            continue
                    k = f"{okind}\x1f{b['rec']}\x1f{b['t']}"
                    db.execute("INSERT OR IGNORE INTO grp(k, kind, rec, t, body) VALUES (?,?,?,?,?)",
                               (k, okind, b["rec"], b["t"], json.dumps(b, sort_keys=True)))
                    db.execute(
                        "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                        (k, o["eid"]),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO prf(k, eid, ref, child) VALUES (?,?,?,?)",
                        (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else "", int(b.get("child") or 0)),
                    )
                cur = db.execute("SELECT k, kind, body FROM grp ORDER BY t, kind, rec")
                for k, okind, body_s in cur:
                    max_n = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
                    refs = tuple(db.execute("SELECT eid, ref, child FROM prf WHERE k = ? ORDER BY eid, ref, child", (k,)).fetchall())
                    body = json.loads(body_s)
                    for occ in range(max_n):
                        yield {"kind": okind, "body": body, "refs": refs, "occ": occ}
            finally:
                db.close()

    @staticmethod
    def _caller_scope(b):
        """A1 (#100): caller tenant/account scope for console-to-delegation joins."""
        return (
            b["idx"],
            b["st"],
            (b.get("tenant") or "").lower(),
            (b.get("caller_account") or b.get("account") or "").lower(),
            b["actor"].lower(),
            b["session_ref"],
        )

    @staticmethod
    def _build_console_index(console_rows):
        """O(N log N) per-caller-scope timeline of confirmed console sign-ins.
        Ties at the same timestamp with differing/missing source IPs collapse immediately to None (no origin claimed)."""
        by_key = defaultdict(lambda: defaultdict(list))
        for o in console_rows:
            b = o["body"]
            if b["outcome"] != "success" or not b["actor"] or not b["session_ref"]:
                continue
            by_key[Cloud._caller_scope(b)][b["t"]].append(o)
        index = {}
        for key, by_t in by_key.items():
            entries = []
            for t in sorted(by_t):
                same = by_t[t]
                ips = {x["body"]["source_ip"] for x in same}
                ip = ips.pop() if len(ips) == 1 else None
                entries.append((t, ip, same))
            index[key] = entries
        return index

    @staticmethod
    def _lookup_console(index, b):
        if not (b["actor"] and b["session_ref"]):
            return None, []
        entries = index.get(Cloud._caller_scope(b))
        if not entries:
            return None, []
        i = bisect_left(entries, (b["t"],)) - 1
        if i < 0:
            return None, []
        _, ip, support = entries[i]
        return (ip, support) if ip else (None, [])

    @staticmethod
    def _mfa_text(mfa):
        if mfa is True:
            return "with MFA"
        if mfa is False:
            return "without MFA"
        return ""

    def _console_finding(self, o):
        b = o["body"]
        who = b["actor"] or "an unknown actor"
        out = b["outcome"]
        if out == "success":
            title = f"{who} signed in to cloud console"
        elif out == "failure":
            title = f"{who} failed to sign in to cloud console"
        else:
            title = f"{who} attempted cloud console sign-in (outcome {out})"
        parts = [x for x in (
            f"service {b['service']}" if b["service"] else "",
            self._mfa_text(b["mfa"]),
            f"from {b['source_ip']}" if b["source_ip"] else "",
            f"region {b['region']}" if b["region"] else "",
            f"account {b['account']}" if b["account"] else "",
            f"error {b['error_code']}" if b["error_code"] else "",
        ) if x]
        sev = "medium" if (out == "success" and b["mfa"] is False) else "low"
        return {
            "rule": "cloud.console_signin", "severity": sev, "outcome": out,
            "title": title, "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [b["actor"]] if b["actor"] else [],
            "addresses": [b["source_ip"]] if b["source_ip"] else [],
            "hosts": [], "idx": b["idx"], "st": b["st"],
            "criterion": "a cloud control-plane console sign-in audit record",
            "detail": "; ".join(parts),
            "proof": _proof("cloud console sign-in records", [o]),
        }

    def _delegation_finding(self, o, console_idx):
        b = o["body"]
        who = b["actor"] or "an unknown actor"
        target = b["resource_name"] or b["resource_id"] or ""
        out = b["outcome"]
        if out == "success":
            if _is_role_assumption(b["operation"]) and _is_role_target(b):
                title = f"{who} assumed role {target}".strip()
            else:
                title = f"{who} ran {b['operation']}" + (f" on {target}" if target else "")
        elif out == "failure":
            title = f"{who} failed {b['operation']}" + (f" for {target}" if target else "")
        else:
            title = f"{who} attempted {b['operation']}" + (f" for {target}" if target else "") + f" (outcome {out})"

        ip = b["source_ip"]
        support = []
        linked_ip = None
        if not ip:
            linked_ip, support = self._lookup_console(console_idx, b)
            ip = linked_ip

        parts = [x for x in (
            f"operation {b['operation']}",
            f"service {b['service']}" if b["service"] else "",
            f"target {target}" if target else "",
            f"invoked by {b['invoking_service']}" if b["invoking_service"] else "",
            self._mfa_text(b["mfa"]),
            f"from {ip}" + (" (console session origin)" if linked_ip else "") if ip else "",
            f"region {b['region']}" if b["region"] else "",
            f"account {b['account']}" if b["account"] else "",
            f"error {b['error_code']}" if b["error_code"] else "",
        ) if x]
        sev = "medium" if out == "success" else "low"
        return {
            "rule": "cloud.delegation", "severity": sev, "outcome": out,
            "title": title, "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [b["actor"]] if b["actor"] else [],
            "addresses": [ip] if ip else [],
            "hosts": [], "idx": b["idx"], "st": b["st"],
            "criterion": "a cloud role delegation or session assumption audit record",
            "detail": "; ".join(parts),
            "proof": _proof("cloud delegation records", [o] + support),
        }

    def _api_change_finding(self, o):
        b = o["body"]
        who = b["actor"] or b["invoking_service"] or "an unknown actor"
        op = b["operation"]
        out = b["outcome"]
        target = b["resource_name"] or b["resource_id"] or ""
        if out == "success":
            title = f"{who} ran {op}" + (f" on {target}" if target else "")
        elif out == "failure":
            title = f"{who} failed {op}" + (f" on {target}" if target else "")
        elif out == "partial":
            title = f"{who} partially completed {op}" + (f" on {target}" if target else "")
        else:
            title = f"{who} attempted {op}" + (f" on {target}" if target else "") + " (outcome unknown)"

        deleg = b.get("delegation") or {}
        deleg_text = ""
        if deleg.get("session_issuer"):
            deleg_text = f"via role {deleg['session_issuer']}"
            if deleg.get("source_actor") and deleg["source_actor"] != b["actor"]:
                deleg_text += f" (source {deleg['source_actor']})"
        parts = [x for x in (
            f"service {b['service']}" if b["service"] else "",
            deleg_text,
            f"invoked by {b['invoking_service']}" if b["invoking_service"] else "",
            f"resource {b['resource_type']}:{b['resource_id']}" if (b["resource_type"] and b["resource_id"])
            else (f"resource {b['resource_id']}" if b["resource_id"] else ""),
            self._mfa_text(b["mfa"]),
            f"from {b['source_ip']}" if b["source_ip"] else "",
            f"region {b['region']}" if b["region"] else "",
            f"account {b['account']}" if b["account"] else "",
            f"error {b['error_code']}" if b["error_code"] else "",
        ) if x]
        sev = "high" if (out == "success" and _HIGH_RISK_WORDS.search(op)) else "medium"
        return {
            "rule": "cloud.api_change", "severity": sev, "outcome": out,
            "title": title, "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [b["actor"]] if b["actor"] else [],
            "addresses": [b["source_ip"]] if b["source_ip"] else [],
            "hosts": [], "idx": b["idx"], "st": b["st"],
            "criterion": "a cloud control-plane mutating or failed API operation",
            "detail": "; ".join(parts),
            "proof": _proof("cloud control-plane audit records", [o]),
        }

    def _saas_finding(self, o):
        b = o["body"]
        who = b["actor"] or "an unknown actor"
        op = b["operation"]
        out = b["outcome"]
        ch = b.get("change") or {}
        target = ch.get("grantee") or b["resource_id"] or ""
        if out == "success":
            title = f"{who} ran {op}" + (f" on {target}" if target else "")
        elif out == "failure":
            title = f"{who} failed {op}" + (f" on {target}" if target else "")
        elif out == "partial":
            title = f"{who} partially completed {op}" + (f" on {target}" if target else "")
        else:
            title = f"{who} attempted {op}" + (f" on {target}" if target else "") + " (outcome unknown)"

        role_change = ""
        if ch.get("old_role") or ch.get("new_role"):
            role_change = f"role {ch.get('old_role') or '?'} -> {ch.get('new_role') or '?'}"
        parts = [x for x in (
            f"workload {b['service']}" if b["service"] else "",
            f"tenant {b['tenant']}" if b["tenant"] else "",
            f"resource {b['resource_id']}" if b["resource_id"] else "",
            f"grantee {ch['grantee']}" if ch.get("grantee") else "",
            role_change,
            f"permission {ch['granted_permission']}" if ch.get("granted_permission") else "",
            ", ".join(ch["params"]) if ch.get("params") else "",
            f"from {b['source_ip']}" if b["source_ip"] else "",
            f"error {b['error_code']}" if b["error_code"] else "",
        ) if x]
        accounts = list(dict.fromkeys(x for x in (b["actor"], ch.get("grantee")) if x))
        sev = "high" if (out == "success" and _HIGH_RISK_WORDS.search(op)) else "medium"
        return {
            "rule": "cloud.saas_change", "severity": sev, "outcome": out,
            "title": title, "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": accounts,
            "addresses": [b["source_ip"]] if b["source_ip"] else [],
            "hosts": [], "idx": b["idx"], "st": b["st"],
            "criterion": "a SaaS admin, mailbox, sharing, permission, or consent audit record",
            "detail": "; ".join(parts),
            "proof": _proof("SaaS admin audit records", [o]),
        }

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        """Single-pass disk-backed deduplication for findings and/or confirmed graph facts."""
        out = []
        entities = {}
        rels = {}

        def add_ent(kind, eid):
            entities[(kind, eid)] = {"kind": kind, "id": eid, "attributes": {}}

        def add_rel(src_kind, src_id, rel_kind, dst_kind, dst_id, t, evidence):
            add_ent(src_kind, src_id)
            add_ent(dst_kind, dst_id)
            key = (src_id, rel_kind, dst_id)
            cur = rels.get(key)
            if cur is None:
                rels[key] = {"source": src_id, "target": dst_id, "kind": rel_kind,
                             "first": t, "last": t, "count": 1, "evidence": evidence}
            else:
                cur["count"] += 1
                if t is not None:
                    cur["first"] = t if cur["first"] is None else min(cur["first"], t)
                    cur["last"] = t if cur["last"] is None else max(cur["last"], t)

        obs = iter(self.observations(entities_dir))
        first = next(obs, None)
        if first is None:
            return [], ([], [])
        scratch = Path(entities_dir) / ".scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sv-cloud-dedup-", dir=scratch) as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "dedup.db"))
            db.execute("PRAGMA temp_store = FILE")
            try:
                db.executescript(
                    "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, rec TEXT, t REAL, body TEXT);"
                    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
                    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, child INTEGER NOT NULL, PRIMARY KEY (k, eid, ref, child));"
                    "CREATE INDEX grp_ord ON grp(t, kind, rec);"
                    "CREATE INDEX grp_kind ON grp(kind, t, rec);"
                )
                for o in chain((first,), obs):
                    okind = o["kind"]
                    b = o["body"]
                    if not want_findings and want_facts:
                        if b["outcome"] != "success" or not b["actor"]:
                            continue
                        if okind == "cloud_console" and not b["source_ip"]:
                            continue
                        if okind == "cloud_api" and not (_is_role_assumption(b["operation"]) and _is_role_target(b)):
                            continue
                        if okind == "saas_admin" and not (_is_saas_grant(b["operation"]) and (b.get("change") or {}).get("grantee")):
                            continue
                    elif okind != "cloud_console":
                        if okind == "cloud_api" and not _is_delegation(b["operation"]):
                            if b["activity"] in ("Read", "List") and b["outcome"] != "failure":
                                continue
                        elif okind == "saas_admin":
                            if b["activity"] in ("Read", "List") and b["outcome"] != "failure":
                                continue
                    k = f"{okind}\x1f{b['rec']}\x1f{b['t']}"
                    db.execute("INSERT OR IGNORE INTO grp(k, kind, rec, t, body) VALUES (?,?,?,?,?)",
                               (k, okind, b["rec"], b["t"], json.dumps(b, sort_keys=True)))
                    db.execute(
                        "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                        (k, o["eid"]),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO prf(k, eid, ref, child) VALUES (?,?,?,?)",
                        (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else "", int(b.get("child") or 0)),
                    )

                def _rows(where_sql):
                    cur = db.execute(f"SELECT k, kind, body FROM grp WHERE {where_sql} ORDER BY t, kind, rec")
                    q = db.cursor()
                    for k, okind, body_s in cur:
                        max_n = q.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
                        refs = tuple(q.execute("SELECT eid, ref, child FROM prf WHERE k = ? ORDER BY eid, ref, child", (k,)))
                        body = json.loads(body_s)
                        for occ in range(max_n):
                            yield {"kind": okind, "body": body, "refs": refs, "occ": occ}

                console_support = []
                for o in _rows("kind = 'cloud_console'"):
                    b = o["body"]
                    if want_findings:
                        out.append(self._console_finding(o))
                        if b["outcome"] == "success" and b["actor"] and b["session_ref"]:
                            console_support.append(o)
                    if want_facts and b["outcome"] == "success" and b["actor"] and b["source_ip"]:
                        add_rel("ip", b["source_ip"], "logged-on-as", "account", b["actor"], b["t"], b["operation"])

                console_idx = self._build_console_index(console_support) if want_findings else {}
                console_support.clear()

                for o in _rows("kind != 'cloud_console'"):
                    kind = o["kind"]
                    b = o["body"]
                    if want_findings:
                        if kind == "cloud_api":
                            if _is_delegation(b["operation"]):
                                out.append(self._delegation_finding(o, console_idx))
                            else:
                                out.append(self._api_change_finding(o))
                        elif kind == "saas_admin":
                            out.append(self._saas_finding(o))
                    if want_facts and b["outcome"] == "success" and b["actor"]:
                        actor = b["actor"]
                        if kind == "cloud_api" and _is_role_assumption(b["operation"]) and _is_role_target(b):
                            target = b["resource_name"] or b["resource_id"]
                            if target:
                                add_rel("account", actor, "assumed-role", "account", target, b["t"], b["operation"])
                        elif kind == "saas_admin" and _is_saas_grant(b["operation"]):
                            grantee = (b.get("change") or {}).get("grantee")
                            if grantee and grantee.lower() != actor.lower():
                                add_rel("account", actor, "granted-access-to", "account", grantee, b["t"], b["operation"])
            finally:
                db.close()

        findings_out = sorted(out, key=lambda f: (f["t0"], f["rule"], f["title"], f["detail"])) if want_findings else []
        facts_out = (
            ([entities[k] for k in sorted(entities)], [rels[k] for k in sorted(rels)])
            if want_facts else ([], [])
        )
        return findings_out, facts_out

    def findings_and_facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=True)

    def findings(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=False)[0]

    def facts(self, entities_dir):
        """Emit graph entities and relations ONLY for confirmed successes and exact grant actions."""
        return self._scan(entities_dir, want_findings=False, want_facts=True)[1]

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Cloud()
