"""Module 5, Cloud & SaaS Activity (docs/modules/cloud.md): a typed module (4i) over cloud control-plane and SaaS
admin audit records read through the App family.

It answers: who acted under which effective identity (user, role session, service principal) against which resource;
whether a console sign-in, role delegation, control-plane mutation, or SaaS mailbox/sharing/permission/consent change
succeeded, partially succeeded, failed, or had an unknown outcome; and whether an unambiguous earlier console sign-in
explains a later delegation's source address.

Records arrays (`Records: [...]`) are split into independent child observations in the existing pull pass without
reading wrapper metadata or cross-binding sibling fields. Raw access keys, session IDs, and bearer/secret values are
never retained: scoped identifiers use HMAC-SHA256 via `scoped()`, and all retained text passes through the shared
`incident.evidence.mask` / `pivot_graph` masker.

Semantics follow the pinned upstreams:
- ocsf/ocsf-schema 8f2d17b: events/application/api_activity.json, events/iam/{account_change,entity_management}.json
- elastic/integrations 3b8ed43: cloud control-plane audit, object-store Records arrays, and SaaS admin audit pipelines
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from bisect import bisect_left
from collections import Counter, defaultdict

from voyager import common
from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.analyzers.base import Analyzer, record_text
from voyager.analyzers.incident import evidence as ev_mask
from voyager.families.base import SKIP
from voyager.families.envelope import envelope

_SEP = "\x1f"

# Order-independent structural prefilter & unread_hint covering ONLY:
# 1) Normalized OCSF cloud API activity (`class_uid` + `api: {...}`)
# 2) Native control-plane audit (`eventName` + `eventSource`)
# 3) SaaS admin audit (`CreationTime` + `Operation`)
# Explicitly excludes Identity SSO (`eventType: user.authentication.*`), generic App KV logs, Secrets store audits
# (`type: request|response`), and OCSF findings (`class_uid` without `api: {...}`).
SHAPE = "|".join((
    r'(?s:"class_uid"\s*:\s*\d+(?=.*?"api"\s*:\s*\{)|"api"\s*:\s*\{(?=.*?"class_uid"\s*:\s*\d+))',
    r'(?s:"eventName"\s*:(?=.*?"eventSource"\s*:)|"eventSource"\s*:(?=.*?"eventName"\s*:))',
    r'(?s:"CreationTime"\s*:(?=.*?"Operation"\s*:)|"Operation"\s*:(?=.*?"CreationTime"\s*:))',
))

_OUTCOME_WORDS = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "true": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "false": "failure",
    "partial": "partial", "partiallysucceeded": "partial", "partialsuccess": "partial",
}

_CONSOLE_OPS = frozenset({"consolesignin", "consolelogin", "console_signin", "console_login"})
_DELEGATION_OPS = frozenset({
    "assumerole", "assumerolewithwebidentity", "assumerolewithsaml", "getsessiontoken",
    "getfederationtoken", "switchrole", "impersonate", "impersonateserviceaccount",
})
_READ_PREFIXES = ("get", "read", "list", "describe", "head", "lookup", "search", "query", "view", "check", "fetch")
_CREATE_PREFIXES = ("create", "put", "add", "register", "new", "enable", "attach", "grant", "assign", "share", "invite")
_UPDATE_PREFIXES = ("update", "set", "modify", "change", "edit", "patch", "replace", "rotate", "reset")
_DELETE_PREFIXES = ("delete", "remove", "revoke", "disable", "detach", "terminate", "drop", "purge", "unbind")

_HIGH_RISK_WORDS = re.compile(
    r"(?:perm|role|policy|consent|share|sharing|mailbox|rule|forward|grant|admin|member|group|key|token|trust|access)",
    re.I,
)

# Sensitive key names whose raw values must never be copied into parameter summaries.
_SENSITIVE_PARAM_KEYS = frozenset({
    "password", "passwd", "pwd", "secret", "token", "access_token", "refresh_token", "id_token",
    "bearer", "authorization", "apikey", "api_key", "accesskeyid", "secretaccesskey", "sessiontoken",
    "privatekey", "client_secret", "credential", "credentials",
})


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
        return "success" if v == 1 else "failure" if v == 2 else None
    if isinstance(v, str):
        return _OUTCOME_WORDS.get(v.strip().lower().replace("_", "").replace("-", "").replace(" ", ""))
    return None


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


def _child_rec_key(r, child_idx: int, ev: dict) -> str:
    canon = json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    raw = _SEP.join((r["idx"], r["st"], r["host"], str(child_idx), canon))
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _and(items):
    items = list(items)
    if not items:
        return ""
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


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
            "records": [{"eid": e, "ref": ref} for e, ref in sorted(g["refs"]) if ref],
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
        if "class_uid" not in ev or not isinstance(ev.get("api"), dict):
            return None
        api = ev["api"]
        op = _str(api.get("operation"))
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
        outcome = ("failure" if err
                   else _outcome(ev.get("status_id"))
                   or _outcome(ev.get("status"))
                   or _outcome(resp_data.get("result"))
                   or _outcome(resp_data.get("status"))
                   or "unknown")

        res_list = ev.get("resources")
        res0 = _obj(res_list[0]) if isinstance(res_list, list) and res_list else {}
        res_type = _mask(res0.get("type"))
        res_id = _mask(res0.get("uid"))
        res_name = _mask(res0.get("name"))
        req_params = _obj(req.get("parameters"))
        if not res_name and (role_p := _mask(req_params.get("role"))):
            res_name = role_p

        delegation = None
        if akind == "role_session" and (res_name or res_id):
            delegation = {"session_issuer": res_name or res_id, "source_actor": actor,
                          "effective_principal": actor}

        native_time = _str(ev.get("time_dt"))
        t = _epoch(native_time, r["t"])
        kind = "cloud_console" if _is_console(op, service) else "cloud_api"
        req_id = _mask(req.get("uid"))
        region = _str(cloud.get("region")) or _str(ev.get("region"))
        account = _str(_obj(cloud.get("account")).get("uid")) or _str(_obj(cloud.get("account")).get("name"))
        tenant = _str(_obj(cloud.get("org")).get("uid")) or _str(_obj(cloud.get("org")).get("name"))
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
        op = _str(ev.get("eventName"))
        service = _str(ev.get("eventSource"))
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

        # An invoking service alone is NOT a delegation chain; require explicit role/issuer or sourceIdentity context.
        delegation = None
        if akind == "role_session" or issuer_name or source_actor:
            delegation = {
                "session_issuer": issuer_name,
                "source_actor": source_actor,
                "effective_principal": principal_id or actor,
            }

        cred_ref = self._scoped(con, scope, "cred", _str(uid.get("accessKeyId")))
        sess_ref = self._scoped(con, scope, "session", _str(sctx.get("sessionId")) or _str(ev.get("sessionId")))
        mfa = _bool(attrs.get("mfaAuthenticated"))

        err = _mask(_str(ev.get("errorCode")) or _str(ev.get("errorMessage")))
        outcome = ("failure" if err
                   else _outcome(resp.get("result"))
                   or _outcome(resp.get("status"))
                   or _outcome(resp.get("outcome"))
                   or _outcome(resp.get(op))
                   or "unknown")

        res_list = ev.get("resources")
        res0 = (_obj(res_list[0]) if isinstance(res_list, list) and res_list
                else _obj(reqp.get("resource")) or _obj(resp.get("resource")))
        res_type = _mask(res0.get("type"))
        res_id = _mask(_str(res0.get("id")) or _str(res0.get("uid")) or _str(res0.get("ARN")))
        res_name = _mask(_str(res0.get("name")) or _str(_obj(resp.get("resource")).get("name"))
                         or _str(reqp.get("name")) or _str(resp.get("name")))

        native_time = _str(ev.get("eventTime"))
        t = _epoch(native_time, r["t"])
        kind = "cloud_console" if _is_console(op, service) else "cloud_api"
        req_id = _mask(_str(ev.get("requestID")) or _str(ev.get("eventID")))
        region = _str(ev.get("region"))
        account = _str(ev.get("recipientAccountId")) or _str(uid.get("accountId"))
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
        op = _str(ev.get("Operation"))
        workload = _str(ev.get("Workload"))
        tenant = _str(ev.get("OrganizationId"))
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
        grantee = _mask(ev.get("TargetUserOrGroupName"))
        if not grantee and isinstance(ev.get("Target"), list):
            for item in ev["Target"]:
                if isinstance(item, dict) and (tid := _mask(item.get("ID"))):
                    grantee = tid
                    break

        old_role = new_role = granted_perm = None
        if isinstance(ev.get("ModifiedProperties"), list):
            for prop in ev["ModifiedProperties"]:
                if not isinstance(prop, dict):
                    continue
                pname = (_str(prop.get("Name")) or "").lower()
                if pname == "role" or pname.endswith(".role"):
                    old_role = old_role or _mask(prop.get("OldValue"))
                    new_role = new_role or _mask(prop.get("NewValue"))
                elif "permission" in pname or "scope" in pname or "consent" in pname:
                    granted_perm = granted_perm or _mask(prop.get("NewValue"))

        params = []
        if isinstance(ev.get("Parameters"), list):
            for p in ev["Parameters"]:
                if not isinstance(p, dict):
                    continue
                pk = _str(p.get("Name"))
                pv = _str(p.get("Value"))
                if not (pk and pv):
                    continue
                if pk.lower().replace("-", "_") in _SENSITIVE_PARAM_KEYS:
                    params.append(f"{pk}=****")
                else:
                    params.append(f"{pk}={ev_mask.mask(pv)}")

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

        outcome = _outcome(ev.get("ResultStatus")) or "unknown"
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

    def _seen(self, entities_dir):
        """Deduplicate plain/Base64/URL copies of one record while preserving distinct occurrences and ALL proof refs."""
        groups = {}
        for o in self.observations(entities_dir):
            b = o["body"]
            g = groups.setdefault((o["kind"], b["rec"], b["t"]), {"o": o, "events": Counter(), "refs": set()})
            g["events"][o["eid"]] += 1
            g["refs"].add((o["eid"].hex(), o["ref"].hex() if o["ref"] else ""))
        out = []
        for g in groups.values():
            o = dict(g["o"], refs=tuple(sorted(g["refs"])))
            out += [dict(o, occ=k) for k in range(max(g["events"].values()))]
        return sorted(out, key=lambda o: (o["body"]["t"], o["kind"], o["body"]["rec"], o["occ"]))

    @staticmethod
    def _console_index(rows):
        """O(N log N) per-(idx, st, principal, session) timeline of confirmed console sign-ins.
        Ties at the same timestamp with differing/missing source IPs collapse immediately to None (no origin claimed)."""
        by_key = defaultdict(lambda: defaultdict(list))
        for o in rows:
            if o["kind"] != "cloud_console":
                continue
            b = o["body"]
            if b["outcome"] != "success" or not b["actor"] or not b["session_ref"]:
                continue
            by_key[(b["idx"], b["st"], b["actor"].lower(), b["session_ref"])][b["t"]].append(o)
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
        entries = index.get((b["idx"], b["st"], b["actor"].lower(), b["session_ref"]))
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
            title = f"{who} assumed role {target}".strip() if target else f"{who} ran {b['operation']}"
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

    def findings(self, entities_dir):
        seen = self._seen(entities_dir)
        if not seen:
            return []
        console_idx = self._console_index(seen)
        out = []
        for o in seen:
            kind = o["kind"]
            b = o["body"]
            if kind == "cloud_console":
                out.append(self._console_finding(o))
            elif kind == "cloud_api":
                if _is_delegation(b["operation"]):
                    out.append(self._delegation_finding(o, console_idx))
                elif b["activity"] not in ("Read", "List") or b["outcome"] == "failure":
                    out.append(self._api_change_finding(o))
            elif kind == "saas_admin":
                if b["activity"] not in ("Read", "List") or b["outcome"] == "failure":
                    out.append(self._saas_finding(o))
        return sorted(out, key=lambda f: (f["t0"], f["rule"], f["title"], f["detail"]))

    def facts(self, entities_dir):
        """Emit graph entities and relations ONLY for confirmed successes (never failure, partial, or unknown)."""
        seen = self._seen(entities_dir)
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

        for o in seen:
            b = o["body"]
            if b["outcome"] != "success":
                continue
            actor = b["actor"]
            if not actor:
                continue
            if o["kind"] == "cloud_console" and b["source_ip"]:
                add_rel("ip", b["source_ip"], "logged-on-as", "account", actor, b["t"], b["operation"])
            elif o["kind"] == "cloud_api" and _is_delegation(b["operation"]):
                target = b["resource_name"] or b["resource_id"]
                if target:
                    add_rel("account", actor, "assumed-role", "account", target, b["t"], b["operation"])
            elif o["kind"] == "saas_admin":
                grantee = (b.get("change") or {}).get("grantee")
                if grantee:
                    add_rel("account", actor, "granted-access-to", "account", grantee, b["t"], b["operation"])

        return (
            [entities[k] for k in sorted(entities)],
            [rels[k] for k in sorted(rels)],
        )

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Cloud()
