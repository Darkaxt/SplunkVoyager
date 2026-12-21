"""Module 7, Application Audit & Errors (docs/modules/app_audit.md): built-in typed analyzer (4i) over
application-level audit and operational error records read by the App family (App v25).

Answers: what configuration, policy, permission, record, table, file, or bulk-export changes occurred
(`app_audit.change`), where application authorization was denied (`app_audit.authz_deny`), and where
sustained component error bursts occurred (`app_audit.error_burst`). Explicitly excludes records owned
by identity (M1), secrets (M3), and cloud (M5).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/application/api_activity.json, events/iam/{account_change,entity_management}.json
- elastic/integrations 3b8ed43: generic application & ECS event.category / event.action / event.outcome / error.message
- SigmaHQ/sigma & splunk/security_content 7cb440e: config tampering, bulk export, repeated authorization-denied patterns
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import tempfile
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.incident import evidence as ev_mask

# Strict inline prefilter (order-independent, multiline-safe superset matching App norm_level)
SHAPE = (
    r'"event"\s*:'
    r'|"object_id"\s*:'
    r'|\btablename\s*=\s*"|\bOPERATION_TYPE\s*=\s*"'
    r'|\baction\s+"[^"]+"|;[^;\r\n]+;'
    r'|\\\\'
    r'|permission\s+denied|access\s+denied|\bforbidden\b|\bunauthorized\b|not\s+authorized'
    r'|insufficient\s+(?:privilege|permission)'
    r'|\b(?:ERROR[1-4]?|CRITICAL|FATAL[1-4]?|SEVERE|ERR|FTL|CRIT|EMERG(?:ENCY)?|ALERT|PANIC|WARN(?:ING|[1-4])?)\b'
    r'|["\']?(?:level|severityNumber|severity_number)["\']?\s*[=:]\s*["\']?(?:40|50|60|1[3-9]|2[0-4])["\']?\b'
    r'|["\']?severity["\']?\s*[=:]\s*["\']?[0-4]["\']?\b'
)

# Narrow unread_hint: explicit application audit record envelopes only (never bare "error" prose)
OWN = (
    r'"event"\s*:'
    r'|\btablename="[^"]+".*\bfieldname="|\bfieldname="[^"]+".*\btablename="'
    r'|\bOPERATION_TYPE="'
    r'|"object_id"\s*:'
)

# Fields exclusively owned by earlier App-family modules (identity M1, secrets M3, cloud M5)
_CLOUD_OWNED_FIELDS = frozenset({
    "actor_kind", "invoking_service", "mfa", "region", "account", "tenant",
    "resource_type", "grantee", "old_role", "new_role", "granted_permission",
})
_SECRETS_OWNED_FIELDS = frozenset({"audit_phase", "store_path", "lease_id", "accessor"})
_CLOUD_RAW_RE = re.compile(
    r'"class_uid"\s*:\s*(?:6003|3001|3004|3005|3006)\b'
    r'|(?s:"eventName"\s*:.*"eventSource"\s*:|"eventSource"\s*:.*"eventName"\s*:)'
    r'|(?s:"CreationTime"\s*:.*"Operation"\s*:|"Operation"\s*:.*"CreationTime"\s*:)'
    r'|"Records"\s*:\s*\[',
)

_ERROR_LEVELS = frozenset({"ERROR", "CRITICAL", "FATAL", "SEVERE"})
_FATAL_LEVELS = frozenset({"CRITICAL", "FATAL"})
_DENY_LOG_LEVELS = frozenset({"WARN", "WARNING", "ERROR", "CRITICAL", "FATAL", "SEVERE"})

_AUTHZ_DENY_RE = re.compile(
    r"(?i)\b(?:permission\s+denied|access\s+denied|forbidden|unauthorized|not\s+authorized|"
    r"insufficient\s+(?:privilege|permission)s?|authz[_\s-]?denied)\b"
)

_OUTCOME_MAP = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure",
    "partial": "partial", "partiallysucceeded": "partial",
    "unknown": "unknown", "other": "unknown",
}

# Declarative positive action classification sets (never infer mutations from a read blacklist)
_EXPORT_TOKENS = frozenset({"export", "dump", "backup", "extract"})
_HIGH_RISK_CHANGE_TOKENS = frozenset({
    "config", "configuration", "policy", "setting", "settings", "role", "permission",
    "privilege", "grant", "assign", "revoke", "admin", "account", "user", "group",
    "member", "export", "dump", "backup", "delete", "drop", "alter", "disable", "rotate",
    "key", "secret", "token", "rule", "webhook", "sso", "mfa",
})
_MUTATION_TOKENS = frozenset({
    "create", "add", "insert", "update", "modify", "change", "changed", "edit", "set",
    "put", "patch", "write", "delete", "remove", "drop", "alter", "rename", "grant",
    "assign", "revoke", "enable", "disable", "reset", "rotate",
})
_POSITIVE_GRANT_ACTIONS = frozenset({
    "role.assign", "role.grant", "permission.grant", "permission.assign",
    "group.add", "member.add", "access.grant", "grant", "assign_role", "add_member",
    "grant_role", "grant_permission",
})
_DENY_OR_REVOKE_TOKENS = frozenset({"revoke", "remove", "delete", "unassign", "deny", "drop", "disable"})

# Episode grouping windows (time windows, never numeric caps)
AUTHZ_EPISODE_GAP = 3600.0
ERROR_BURST_GAP = 300.0
ERROR_BURST_MIN = 5


def _mask(v) -> str:
    s = str(v or "").strip()
    return ev_mask.mask(s) if s else ""


def _ip(v) -> str:
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return ""


def _tokens(action: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", (action or "").lower()) if t}


def _is_export(action: str) -> bool:
    return bool(_tokens(action) & _EXPORT_TOKENS)


def _is_committed_change_format(action: str) -> bool:
    """Formats whose parser only admits committed changes (_record_change, _json_record_change)."""
    return action.startswith("changed ") or action == "record change"


def _is_mutation(action: str) -> bool:
    return _is_committed_change_format(action) or bool(_tokens(action) & _MUTATION_TOKENS)


def _change_kind(action: str) -> str:
    """Positive classification: 'mutation', 'export', or '' (ordinary non-mutating traffic skipped)."""
    if _is_mutation(action):
        return "mutation"
    if _is_export(action):
        return "export"
    return ""


def _is_high_risk_change(action: str, obj: str) -> bool:
    return bool((_tokens(action) | _tokens(obj)) & _HIGH_RISK_CHANGE_TOKENS)


def _is_positive_grant(action: str) -> bool:
    norm = re.sub(r"[^a-z0-9._-]+", "", (action or "").strip().lower()).replace("-", "_")
    if _tokens(action) & _DENY_OR_REVOKE_TOKENS:
        return False
    return norm in _POSITIVE_GRANT_ACTIONS or norm.replace(".", "_") in _POSITIVE_GRANT_ACTIONS


def _proof(what: str, items: list[dict]) -> list[dict]:
    by_src: dict[str, list[dict]] = {}
    for item in items:
        b = item["body"]
        src = f"{b['idx']} · {b['st']}" if b["idx"] and b["st"] else (b["st"] or "app_audit")
        by_src.setdefault(src, []).append(item)
    out = []
    for src, group in sorted(by_src.items()):
        ts = [g["body"]["t"] for g in group if g["body"]["t"] is not None]
        recs = []
        seen = set()
        for g in group:
            for eid_hex, ref_hex in g["refs"]:
                key = (eid_hex, ref_hex)
                if key not in seen:
                    seen.add(key)
                    recs.append({"eid": eid_hex, "ref": ref_hex})
        out.append({
            "what": what,
            "source": src,
            "count": len(group),
            "t0": min(ts) if ts else None,
            "t1": max(ts) if ts else None,
            "records": recs,
        })
    return out


class AppAudit(Analyzer):
    name = "app_audit"
    title = "Application Audit & Errors"
    description = "application configuration/record changes, authorization denials, and sustained error bursts"
    listed = False
    consumes = {"app": None}
    keeps = ("app_change", "app_authz_deny", "app_error_burst")
    reads_fields = {
        "app": (
            "action", "component", "user", "target_account", "role", "object", "outcome",
            "error", "client_ip", "url", "session", "request_id", "level", "message", "time",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp or identifiable actor/component for application audit"

    @staticmethod
    def _owned_elsewhere(f: dict, raw: str) -> bool:
        if f.get("event"):
            return True
        if any(f.get(k) is not None for k in _SECRETS_OWNED_FIELDS):
            return True
        if any(f.get(k) is not None for k in _CLOUD_OWNED_FIELDS):
            return True
        if raw and _CLOUD_RAW_RE.search(raw):
            return True
        return False

    @staticmethod
    def _classify(f: dict) -> tuple[str | None, str, str]:
        """Return (observation_kind, resolved_outcome, change_kind) or (None, '', '') when not kept."""
        action = str(f.get("action") or "").strip()
        level = str(f.get("level") or "").strip().upper()
        err = str(f.get("error") or "").strip()
        msg = str(f.get("message") or "").strip()
        deny_text = f"{err} {action} {msg}"
        has_deny = bool(_AUTHZ_DENY_RE.search(deny_text))

        if action:
            raw_out = _OUTCOME_MAP.get(str(f.get("outcome") or "").strip().lower(), "")
            # Explicit denial evidence takes precedence unless the record explicitly affirms success
            if has_deny and raw_out != "success":
                return "app_authz_deny", "failure", "deny"
            ckind = _change_kind(action)
            if not ckind:
                return None, "", ""
            if raw_out:
                outcome = raw_out
            elif err:
                outcome = "failure"
            elif _is_committed_change_format(action):
                outcome = "success"
            else:
                outcome = "unknown"
            return "app_change", outcome, ckind

        if level in _DENY_LOG_LEVELS and has_deny and (f.get("user") or f.get("client_ip")):
            return "app_authz_deny", "failure", "deny"
        if level in _ERROR_LEVELS:
            return "app_error_burst", "failure", "error"
        return None, "", ""

    def wants(self, r):
        if not super().wants(r):
            return False
        f = r["fields"]
        if self._owned_elsewhere(f, r.get("raw") or ""):
            return False
        kind, _, _ = self._classify(f)
        return kind is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up (#201): True iff the store holds
        already-parsed app kinds or unread sample records that App v25 reads and app_audit wants."""
        from voyager.analyzers.base import reading
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        has_samples = "sample_ev" in have
        if "kind_fam" in have:
            q = ("SELECT kf.action, kf.fields, s.raw FROM kind_fam kf "
                 "LEFT JOIN kind k ON k.run=kf.run AND k.tag=kf.tag AND k.sig=kf.sig "
                 "LEFT JOIN sample_ev s ON s.id=k.ev WHERE kf.fam='app'"
                 if has_samples and "kind" in have else
                 "SELECT action, fields, NULL FROM kind_fam WHERE fam='app'")
            for act, fields_s, raw in con.execute(q):
                if raw:
                    r = reading({"_raw": raw, "_time": 1700000000})
                    if r and r["family"] == "app" and self.wants(r):
                        return True
                try:
                    f = json.loads(fields_s or "{}")
                except ValueError:
                    f = {}
                if isinstance(f, dict) and f:
                    if not self._owned_elsewhere(f, raw or "") and self._classify(f)[0] is not None:
                        return True
                elif act:
                    synth = {"action": act} if act.upper() not in _ERROR_LEVELS else {"level": act}
                    if self._classify(synth)[0] is not None:
                        return True
        if has_samples and "kind" in have:
            q_unread = (
                "SELECT s.raw FROM kind k JOIN sample_ev s ON s.id=k.ev "
                "WHERE NOT EXISTS (SELECT 1 FROM kind_fam kf WHERE kf.run=k.run AND kf.tag=k.tag AND kf.sig=k.sig)"
                if "kind_fam" in have else
                "SELECT s.raw FROM kind k JOIN sample_ev s ON s.id=k.ev"
            )
            for (raw,) in con.execute(q_unread):
                if raw and self.may_keep(raw):
                    r = reading({"_raw": raw, "_time": 1700000000})
                    if r and r["family"] == "app" and self.wants(r):
                        return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        if self._owned_elsewhere(f, r.get("raw") or ""):
            return False
        kind, outcome, ckind = self._classify(f)
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        action = _mask(f.get("action"))
        comp = _mask(f.get("component"))
        user = _mask(f.get("user"))
        target = _mask(f.get("target_account"))
        role = _mask(f.get("role"))
        obj = _mask(f.get("object"))
        if not obj and action.startswith("changed "):
            obj = action[len("changed "):].strip()
        ip = _ip(f.get("client_ip"))
        err = _mask(f.get("error"))
        url = _mask(f.get("url"))
        level = str(f.get("level") or "").strip().upper()
        sess = str(f.get("session") or "").strip()
        req = str(f.get("request_id") or "").strip()

        if kind == "app_change" and not (user or ip):
            return "lacking"
        if kind == "app_authz_deny" and not (user or ip):
            return "lacking"

        keys = {
            "principal": user.lower() if user else (ip or None),
            "session": self.scoped(con, "session", sess) if sess else None,
            "request": self.scoped(con, "request", req) if req else None,
            "object": self.scoped(con, "object", obj) if obj else None,
        }
        body = {
            "t": r["t"],
            "idx": r["idx"],
            "st": r["st"],
            "host": _mask(r.get("host")),
            "rec": _record(r),
            "action": action,
            "change_kind": ckind,
            "component": comp,
            "user": user,
            "target_account": target,
            "role": role,
            "object": obj,
            "client_ip": ip,
            "error": err,
            "url": url,
            "level": level,
            "outcome": outcome,
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _iter_dedup(self, entities_dir, *, kind=None, by_actor: bool = False):
        """Disk-backed bounded deduplication stream: merges plain/Base64/URL views of the same record
        while keeping repeated real occurrences and preserving all proof refs."""
        with tempfile.TemporaryDirectory(prefix="sv-app-audit-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "dedup.db"))
            try:
                db.executescript(
                    "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, idx TEXT, st TEXT, comp TEXT, "
                    "actor TEXT, t REAL, rec TEXT, body TEXT);"
                    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
                    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
                    "CREATE INDEX grp_ord_actor ON grp(kind, idx, st, comp, actor, t, rec);"
                    "CREATE INDEX grp_ord_comp ON grp(kind, idx, st, comp, t, rec);"
                )
                for o in self.observations(entities_dir, kind=kind):
                    okind = o["kind"]
                    b = o["body"]
                    k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['rec']}\x1f{b['t']}"
                    actor = (b.get("user") or b.get("client_ip") or "").lower()
                    comp = (b.get("component") or "").lower()
                    db.execute(
                        "INSERT OR IGNORE INTO grp(k, kind, idx, st, comp, actor, t, rec, body) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (k, okind, b["idx"], b["st"], comp, actor, b["t"], b["rec"], json.dumps(b, sort_keys=True)),
                    )
                    db.execute(
                        "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                        (k, o["eid"]),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO prf(k, eid, ref) VALUES (?,?,?)",
                        (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
                    )
                order_cols = "kind, idx, st, comp, actor, t, rec" if by_actor else "kind, idx, st, comp, t, rec"
                cur = db.execute(f"SELECT k, kind, body FROM grp ORDER BY {order_cols}")
                for k, okind, body_s in cur:
                    max_n = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
                    refs = tuple(db.execute(
                        "SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,)
                    ).fetchall())
                    body = json.loads(body_s)
                    for _ in range(max_n):
                        yield {"kind": okind, "body": body, "refs": refs}
            finally:
                db.close()

    @staticmethod
    def _change_finding(o: dict) -> dict:
        b = o["body"]
        who_typ = "account" if b["user"] else ("ip" if b["client_ip"] else "text")
        who = b["user"] or b["client_ip"] or "an unknown actor"
        action = b["action"] or "change"
        obj = b["object"]
        out = b["outcome"]
        if out == "success" and action.startswith("changed "):
            tparts = [(who_typ, who), ("text", " changed "), ("resource", obj or action[len("changed "):].strip())]
        else:
            verb = " ran " if out == "success" else (" failed " if out == "failure" else " attempted ")
            tparts = [(who_typ, who), ("text", verb), ("action", action)]
            if obj:
                tparts += [("text", " on "), ("resource", obj)]
            if out not in ("success", "failure"):
                tparts.append(("text", f" (outcome {out})"))
        title = "".join(t for _, t in tparts)

        sev = ("high" if _is_high_risk_change(action, obj) else "medium") if out == "success" else "low"

        dslots = [
            ("component", "component ", b["component"]),
            ("account", "target ", b["target_account"]),
            ("role", "role ", b["role"]),
            ("resource", "object ", obj),
            ("ip", "from ", b["client_ip"]),
            ("url", "url ", b["url"]),
            ("error", "error ", b["error"]),
        ]
        dparts = []
        for styp, prefix, val in dslots:
            if val:
                if dparts:
                    dparts.append(("text", "; "))
                dparts += [("text", prefix), (styp, val)]
        detail = "".join(t for _, t in dparts)
        accounts = [a for a in dict.fromkeys((b["user"], b["target_account"])) if a]
        values = {"action": [action]}
        if obj:
            values["resource"] = [obj]
        if b["component"]:
            values["component"] = [b["component"]]
        if b["role"]:
            values["role"] = [b["role"]]
        if b["url"]:
            values["url"] = [b["url"]]
        return {
            "rule": "app_audit.change",
            "severity": sev,
            "outcome": out,
            "title": title,
            "title_parts": tparts,
            "t0": b["t"],
            "t1": b["t"],
            "count": 1,
            "accounts": accounts,
            "addresses": [b["client_ip"]] if b["client_ip"] else [],
            "hosts": [b["host"]] if b["host"] else [],
            "idx": b["idx"],
            "st": b["st"],
            "criterion": "an application configuration, policy, permission, record, or bulk-export audit event",
            "detail": detail,
            "detail_parts": dparts,
            "values": values,
            "proof": _proof("application change audit records", [o]),
        }

    @staticmethod
    def _authz_episode_finding(ep: list[dict]) -> dict:
        first, last = ep[0]["body"], ep[-1]["body"]
        who_typ = "account" if first["user"] else ("ip" if first["client_ip"] else "text")
        who = first["user"] or first["client_ip"] or "an unknown actor"
        comp_typ = "component" if first["component"] else "text"
        comp = first["component"] or first["st"] or "application"
        n = len(ep)
        actions = list(dict.fromkeys(x["body"]["action"] for x in ep if x["body"]["action"]))
        if n == 1 and actions:
            tparts = [(who_typ, who), ("text", " denied authorization for "), ("action", actions[0]),
                      ("text", " in "), (comp_typ, comp)]
        elif n == 1:
            tparts = [(who_typ, who), ("text", " denied authorization in "), (comp_typ, comp)]
        else:
            tparts = [(who_typ, who), ("text", " denied authorization in "), (comp_typ, comp), ("text", f" ({n}x)")]
        title = "".join(t for _, t in tparts)

        privileged = any(_is_high_risk_change(x["body"]["action"], x["body"]["object"]) for x in ep)
        sev = "high" if (n >= 3 or privileged) else "medium"
        ips = sorted({x["body"]["client_ip"] for x in ep if x["body"]["client_ip"]})
        hosts = sorted({x["body"]["host"] for x in ep if x["body"]["host"]})
        accounts = sorted({x["body"]["user"] for x in ep if x["body"]["user"]})
        errors = list(dict.fromkeys(x["body"]["error"] for x in ep if x["body"]["error"]))
        dparts = [("text", "component "), (comp_typ, comp)]
        if actions:
            dparts.append(("text", "; actions "))
            for i, act in enumerate(actions):
                if i:
                    dparts.append(("text", ", "))
                dparts.append(("action", act))
        if ips:
            dparts += [("text", "; from "), ("text", ", ".join(ips))]
        if errors:
            dparts.append(("text", "; errors "))
            for i, er in enumerate(errors):
                if i:
                    dparts.append(("text", ", "))
                dparts.append(("error", er))
        detail = "".join(t for _, t in dparts)
        values = {}
        if first["component"]:
            values["component"] = [first["component"]]
        if actions:
            values["action"] = actions
        objs = list(dict.fromkeys(x["body"]["object"] for x in ep if x["body"]["object"]))
        if objs:
            values["resource"] = objs
        return {
            "rule": "app_audit.authz_deny",
            "severity": sev,
            "outcome": "failure",
            "title": title,
            "title_parts": tparts,
            "t0": first["t"],
            "t1": last["t"],
            "count": n,
            "accounts": accounts,
            "addresses": ips,
            "hosts": hosts,
            "idx": first["idx"],
            "st": first["st"],
            "criterion": "explicit application authorization or permission denial records",
            "detail": detail,
            "detail_parts": dparts,
            "values": values,
            "proof": _proof("application authorization denial records", ep),
        }

    @staticmethod
    def _error_burst_finding(ep: list[dict]) -> dict:
        first, last = ep[0]["body"], ep[-1]["body"]
        comp_typ = "component" if first["component"] else "text"
        comp = first["component"] or first["st"] or "application"
        n = len(ep)
        has_fatal = any(x["body"]["level"] in _FATAL_LEVELS for x in ep)
        sev = "high" if has_fatal else "medium"
        tparts = [("text", "Error burst in "), (comp_typ, comp), ("text", f" ({n} error events)")]
        title = "".join(t for _, t in tparts)
        errors = list(dict.fromkeys(x["body"]["error"] for x in ep if x["body"]["error"]))
        accounts = sorted({x["body"]["user"] for x in ep if x["body"]["user"]})
        ips = sorted({x["body"]["client_ip"] for x in ep if x["body"]["client_ip"]})
        hosts = sorted({x["body"]["host"] for x in ep if x["body"]["host"]})
        levels = sorted({x["body"]["level"] for x in ep if x["body"]["level"]})
        dparts = [("text", "component "), (comp_typ, comp)]
        if levels:
            dparts += [("text", "; levels "), ("text", ", ".join(levels))]
        if errors:
            dparts.append(("text", "; exceptions "))
            for i, er in enumerate(errors):
                if i:
                    dparts.append(("text", ", "))
                dparts.append(("error", er))
        if ips:
            dparts += [("text", "; from "), ("text", ", ".join(ips))]
        detail = "".join(t for _, t in dparts)
        values = {"component": [first["component"]]} if first["component"] else {}
        return {
            "rule": "app_audit.error_burst",
            "severity": sev,
            "outcome": "failure",
            "title": title,
            "title_parts": tparts,
            "t0": first["t"],
            "t1": last["t"],
            "count": n,
            "accounts": accounts,
            "addresses": ips,
            "hosts": hosts,
            "idx": first["idx"],
            "st": first["st"],
            "criterion": f"at least {ERROR_BURST_MIN} application error events within {int(ERROR_BURST_GAP)} s",
            "detail": detail,
            "detail_parts": dparts,
            "values": values,
            "proof": _proof("application error burst records", ep),
        }

    def findings(self, entities_dir):
        out = []
        # 1) Application changes
        for o in self._iter_dedup(entities_dir, kind="app_change"):
            out.append(self._change_finding(o))

        # 2) Authorization denials grouped per (idx, st, component, actor_or_ip) within AUTHZ_EPISODE_GAP
        cur_key = None
        cur_ep: list[dict] = []
        for o in self._iter_dedup(entities_dir, kind="app_authz_deny", by_actor=True):
            b = o["body"]
            key = (b["idx"], b["st"], b["component"].lower(), (b["user"] or b["client_ip"]).lower())
            if cur_ep and (key != cur_key or (b["t"] - cur_ep[-1]["body"]["t"]) > AUTHZ_EPISODE_GAP):
                out.append(self._authz_episode_finding(cur_ep))
                cur_ep = []
            cur_key = key
            cur_ep.append(o)
        if cur_ep:
            out.append(self._authz_episode_finding(cur_ep))

        # 3) Error bursts grouped per (idx, st, component) within ERROR_BURST_GAP (emitting >= ERROR_BURST_MIN)
        cur_key = None
        cur_ep = []
        for o in self._iter_dedup(entities_dir, kind="app_error_burst"):
            b = o["body"]
            key = (b["idx"], b["st"], b["component"].lower())
            if cur_ep and (key != cur_key or (b["t"] - cur_ep[-1]["body"]["t"]) > ERROR_BURST_GAP):
                if len(cur_ep) >= ERROR_BURST_MIN:
                    out.append(self._error_burst_finding(cur_ep))
                cur_ep = []
            cur_key = key
            cur_ep.append(o)
        if len(cur_ep) >= ERROR_BURST_MIN:
            out.append(self._error_burst_finding(cur_ep))

        out.sort(key=lambda f: (f["t0"] is None, f["t0"] or 0.0, f["rule"], f["title"]))
        return out

    def facts(self, entities_dir):
        """Emit confirmed graph facts only on positive (outcome == 'success') application changes."""
        ents: dict[str, dict] = {}
        rels: dict[tuple[str, str, str], dict] = {}

        def _ent(kind: str, val: str):
            eid = f"{kind}:{val}"
            if eid not in ents:
                ents[eid] = {"kind": kind, "id": eid, "attributes": {"name": val}}
            return eid

        def _rel(src: str, tgt: str, kind: str, t: float | None, evidence: str):
            k = (src, tgt, kind)
            r = rels.get(k)
            if r is None:
                rels[k] = {"source": src, "target": tgt, "kind": kind, "first": t, "last": t,
                           "count": 1, "evidence": evidence}
            else:
                r["count"] += 1
                if t is not None:
                    r["first"] = t if r["first"] is None or t < r["first"] else r["first"]
                    r["last"] = t if r["last"] is None or t > r["last"] else r["last"]

        for o in self._iter_dedup(entities_dir, kind="app_change"):
            b = o["body"]
            ckind = b.get("change_kind") or _change_kind(b.get("action") or "")
            if b["outcome"] != "success" or ckind != "mutation" or not b["user"]:
                continue
            actor_id = _ent("account", b["user"])
            if b["object"]:
                res_id = _ent("resource", b["object"])
                _rel(actor_id, res_id, "modified", b["t"], b["action"] or "app_change")
            if (b["target_account"] and b["target_account"].lower() != b["user"].lower()
                    and _is_positive_grant(b["action"])):
                tgt_id = _ent("account", b["target_account"])
                _rel(actor_id, tgt_id, "granted-access-to", b["t"], b["action"])

        return list(ents.values()), list(rels.values())


ANALYZER = AppAudit()
