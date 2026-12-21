"""Module 8, Directory & LDAP Activity (docs/modules/directory.md): built-in typed analyzer (4i) over
Directory family records (voyager/families/directory.py v3: 389/OpenLDAP access logs, AD Event 1644
search diagnostics, and directory object change records).

Answers: where LDAP bind anomalies occurred (`directory.bind_anomaly`), where sensitive or broad
directory reconnaissance ran (`directory.recon`), and what directory objects were changed
(`directory.object_change`). Correlates multi-line LDAP `connection` -> `BIND`/`SRCH`/`MOD` ->
`RESULT` -> `UNBIND`/`closed` lifecycles in a single disk-backed streaming pass per connection.

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/iam/{authentication,account_change,group_management,entity_management}.json
- elastic/integrations 3b8ed43: directory / AD / LDAP field mappings
- SigmaHQ/sigma & splunk/security_content 7cb440e: AD Event 1644 and LDAP recon signatures
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import tempfile
from collections import deque
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.incident import evidence as ev_mask

# Strict inline prefilter (case-insensitive superset over plain + shared decoded views)
SHAPE = (
    r'\bconn=\d+\s+(?:op=\d+|fd=\d+|slot=\d+|ACCEPT\b|connection\b)'
    r'|\bEventCode=1644\b|Data\[StartingNode\]|<EventID>1644<'
    r'|["\'](?:event_?id|EventID)["\']\s*:\s*1644\b'
    r'|\b(?:admonEventType|changeType|distinguishedName|objectSid)='
)

# Narrow unread_hint: explicit directory/LDAP/1644/change-monitor envelopes only
OWN = (
    r'\bconn=\d+\s+(?:op=\d+|fd=\d+|slot=\d+|ACCEPT\b|connection\b)'
    r'|\bEventCode=1644\b|Data\[StartingNode\]|<EventID>1644<'
    r'|\badmonEventType='
)

_LDAP_BIND_OPS = frozenset({"connection", "BIND", "RESULT", "UNBIND"})
_LDAP_CHANGE_OPS = frozenset({"ADD", "MOD", "DEL", "MODRDN"})
_OBJECT_MUTATION_OPS = frozenset({
    "object add", "object modify", "object delete", "object update",
    "object created", "object modified", "object deleted", "object updated",
    "object rename", "object renamed", "object move", "object moved",
})
_COMPATIBLE_DIR_ACTIONS = _LDAP_BIND_OPS | _LDAP_CHANGE_OPS | {"SRCH"} | _OBJECT_MUTATION_OPS
_SIMPLE_METHODS = frozenset({"128", "simple"})
_TLS_WORDS = frozenset({"tls", "ssl", "ldaps", "starttls"})
_SUB_ORDER = {"open": 0, "conn": 1, "bind": 2, "srch": 2, "srch_1644": 2, "ldap": 2, "result": 3, "unbind": 4, "closed": 4}

# Direct credential/password attributes: always high-risk regardless of search scope
_SECRET_RECON_RE = re.compile(
    r"(?i)(?:ms-Mcs-AdmPwd|msLAPS-|userPassword|unixUserPassword|unicodePwd|lmPwdHistory|ntPwdHistory)"
)
# High-risk directory reconnaissance filters (or non-base enumeration attributes)
_SENSITIVE_RECON_RE = re.compile(
    r"(?i)(?:"
    r"servicePrincipalName"
    r"|userAccountControl"
    r"|adminCount\s*=\s*1|adminCount\b"
    r"|msDS-AllowedToDelegateTo|msDS-AllowedToActOnBehalfOfOtherIdentity"
    r"|sIDHistory"
    r"|ntSecurityDescriptor"
    r"|trustedDomain|trustPartner"
    r"|gPCFileSysPath"
    r"|Domain\s+Admins|Enterprise\s+Admins|Schema\s+Admins|Administrators|Account\s+Operators"
    r"|1\.2\.840\.113556\.1\.4\.803|1\.2\.840\.113556\.1\.4\.804|1\.2\.840\.113556\.1\.4\.1941"
    r")"
)
_WILDCARD_FILTER_RE = re.compile(
    r"(?i)^\s*\(\s*(?:objectClass=\*|uid=\*|sAMAccountName=\*|cn=\*|objectCategory=(?:person|user|computer|group)|mail=\*)\s*\)\s*$"
)
_PRIVILEGED_TARGET_RE = re.compile(
    r"(?i)(?:domain\s+admins|enterprise\s+admins|schema\s+admins|administrators|directory\s+manager|"
    r"cn=admin\b|uid=admin\b|uid=root\b|cn=root\b|ou=groups\b|policy|trust|gpo|\bgroup\b|\bperson\b|\buser\b|\bcomputer\b)"
)
_PRIVILEGED_BIND_RE = re.compile(
    r"(?i)(?:domain\s+admins|enterprise\s+admins|schema\s+admins|administrators|directory\s+manager|"
    r"(?:cn|uid)=admin\b|(?:cn|uid)=root\b)"
)

BIND_BURST_GAP = 3600.0
BIND_BURST_MIN = 3
RESULT_MATCH_GAP = 3600.0
SWEEP_ENTRIES_HIGH = 100
SWEEP_ENTRIES_WILDCARD = 20
SWEEP_ELAPSED_MS_WILDCARD = 500.0


def _mask(v) -> str:
    s = str(v or "").strip()
    return ev_mask.mask(s) if s else ""


def _ip(v) -> str:
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return ""


def _int_or_none(v) -> int | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        try:
            return int(float(s))
        except ValueError:
            return None


def _float_or_none(v) -> float | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _is_tls(transport: str) -> bool:
    return (transport or "").strip().lower() in _TLS_WORDS


def _proof(what: str, items: list[dict]) -> list[dict]:
    by_src: dict[str, list[dict]] = {}
    for item in items:
        b = item["body"]
        src = f"{b['idx']} · {b['st']}" if b["idx"] and b["st"] else (b["st"] or "directory")
        by_src.setdefault(src, []).append(item)
    out = []
    for src, group in sorted(by_src.items()):
        ts = [g["body"]["t"] for g in group if g["body"]["t"] is not None]
        recs, seen = [], set()
        for g in group:
            for pair in tuple(g["refs"]) + tuple(g.get("extra_refs") or ()):
                key = (pair[0], pair[1])
                if key not in seen:
                    seen.add(key)
                    recs.append({"eid": key[0], "ref": key[1]})
        out.append({
            "what": what, "source": src, "count": len(group),
            "t0": min(ts) if ts else None, "t1": max(ts) if ts else None, "records": recs,
        })
    return out


class _GraphSink:
    """Collects findings and confirmed graph facts for one streaming correlation pass."""

    def __init__(self, *, want_findings: bool, want_facts: bool):
        self.want_findings = want_findings
        self.want_facts = want_facts
        self.findings: list[dict] = []
        self.ents: dict[str, dict] = {}
        self.rels: dict[tuple[str, str, str], dict] = {}

    def add_finding(self, f: dict) -> None:
        if self.want_findings:
            self.findings.append(f)

    def add_rel(self, src_kind: str, src_val: str, tgt_kind: str, tgt_val: str, kind: str,
                t: float | None, evidence: str) -> None:
        if not self.want_facts or not src_val or not tgt_val:
            return
        sid, tid = f"{src_kind}:{src_val}", f"{tgt_kind}:{tgt_val}"
        self.ents.setdefault(sid, {"kind": src_kind, "id": sid, "attributes": {"name": src_val}})
        self.ents.setdefault(tid, {"kind": tgt_kind, "id": tid, "attributes": {"name": tgt_val}})
        k = (sid, tid, kind)
        r = self.rels.get(k)
        if r is None:
            self.rels[k] = {"source": sid, "target": tid, "kind": kind, "first": t, "last": t,
                            "count": 1, "evidence": evidence}
        else:
            r["count"] += 1
            if t is not None:
                r["first"] = t if r["first"] is None or t < r["first"] else r["first"]
                r["last"] = t if r["last"] is None or t > r["last"] else r["last"]


class _ConnState:
    """O(1) connection-lifetime state for one (idx, st, host, conn) stream (#199, #207)."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.client_ip = ""
        self.server_ip = ""
        self.tls = False
        self.conn_refs: list[tuple[str, str]] = []
        self.bound_dn = ""
        self.bind_refs: list[tuple[str, str]] = []
        self.pending: dict[str, dict] = {}
        self.last_t: float | None = None

    def invalidate_auth(self):
        self.bound_dn = ""
        self.bind_refs = []


def _classify_recon(b: dict, entries: int | None, elapsed: float | None) -> tuple[str | None, str]:
    """Return (severity, reason) if a search is reconnaissance, else (None, '') (#200)."""
    scope = (b["scope"] or "").strip().lower()
    is_base = scope in ("0", "base")
    flt = b["filter"] or ""
    attrs = b["attrs"] or ""
    if _SECRET_RECON_RE.search(f"{flt} {attrs}"):
        return "high", "sensitive credential or password attribute query"
    if _SENSITIVE_RECON_RE.search(flt):
        return "high", "sensitive credential, delegation, ACL, or privileged filter query"
    if not is_base and _SENSITIVE_RECON_RE.search(attrs):
        return "high", "sensitive directory attribute enumeration"
    if entries is not None and entries >= SWEEP_ENTRIES_HIGH:
        return "medium", f"broad directory sweep returning {entries} entries"
    if not is_base and _WILDCARD_FILTER_RE.match(flt):
        if (entries is not None and entries >= SWEEP_ENTRIES_WILDCARD) or (
            elapsed is not None and elapsed >= SWEEP_ELAPSED_MS_WILDCARD
        ):
            return "medium", "broad wildcard directory sweep"
    return None, ""


def _record_failed_bind(db: sqlite3.Connection, b: dict, cip: str, rc: str, refs, extra_refs, max_n: int) -> None:
    """Spool a terminal failed bind to SQLite (never unbounded Python RAM) when a client IP or DN exists (#206, #207)."""
    grp_ip = cip.lower()
    grp_dn = (b["dn"] or "").lower()
    if not grp_ip and not grp_dn:
        return
    row = (
        b["idx"], b["st"], b["host"], grp_ip, grp_dn, b["t"], b["rec"], rc,
        json.dumps(b, sort_keys=True), json.dumps(list(refs)), json.dumps(list(extra_refs)),
    )
    for _ in range(max_n):
        db.execute(
            "INSERT INTO failed_bind(idx, st, host, grp_ip, grp_dn, t, rec, result, body, refs, extra_refs) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            row,
        )


def _emit_bind_outcome(db: sqlite3.Connection, sink: _GraphSink, state: _ConnState, p: dict,
                       res_body: dict | None, res_refs: tuple[tuple[str, str], ...]) -> None:
    """Resolve one BIND request against its unique in-lifetime RESULT (or None if missing) (#199, #205)."""
    b = p["body"]
    cip = p["client_ip"]
    witness = tuple(p["witness_refs"]) + tuple(res_refs)
    rc = res_body["result"] if res_body else ""
    dn = b["dn"]
    is_anon = b["anonymous"] == "true" and not dn

    if rc == "14":
        # Non-terminal SASL bind-in-progress negotiation: neither authenticated nor failed (#205)
        state.invalidate_auth()
        return

    if rc == "0":
        if dn:
            # Assign identity at RESULT completion time with bind+result witnesses (#199)
            state.bound_dn = dn
            state.bind_refs = list(p["refs"]) + list(res_refs)
            if b["method"].lower() in _SIMPLE_METHODS and not (p["tls"] or state.tls):
                _emit_simple_bind(sink, p, cip, witness)
        elif is_anon:
            state.invalidate_auth()
            _emit_anonymous_bind(sink, p, cip, "0", "success", witness)
        else:
            state.invalidate_auth()
        return

    if rc:
        # Terminal bind failure: keep identity cleared and spool to disk for rolling-window grouping
        state.invalidate_auth()
        _record_failed_bind(db, b, cip, rc, p["refs"], witness, p["max_n"])
        return

    # No RESULT in lifetime
    state.invalidate_auth()
    if is_anon:
        _emit_anonymous_bind(sink, p, cip, "", "unknown", witness)


def _emit_anonymous_bind(sink: _GraphSink, p: dict, cip: str, rc: str, outcome: str, witness) -> None:
    b = p["body"]
    parts = [x for x in (
        f"from {cip}" if cip else "",
        f"conn {b['conn']}" if b["conn"] else "",
        f"result {rc}" if rc else "no RESULT record",
    ) if x]
    for _ in range(p["max_n"]):
        item = {"body": b, "refs": p["refs"], "extra_refs": witness}
        sink.add_finding({
            "rule": "directory.bind_anomaly",
            "severity": "medium" if outcome == "success" else "low",
            "outcome": outcome,
            "title": "Anonymous LDAP bind" + (f" from {cip}" if cip else ""),
            "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [], "addresses": [cip] if cip else [],
            "hosts": [b["host"]] if b["host"] else [],
            "idx": b["idx"], "st": b["st"],
            "criterion": "an explicitly anonymous LDAP bind (empty bind DN)",
            "detail": "; ".join(parts),
            "proof": _proof("anonymous LDAP bind records", [item]),
        })


def _emit_simple_bind(sink: _GraphSink, p: dict, cip: str, witness) -> None:
    """Report named simple authentication without inferring cleartext when transport is unknown (#205)."""
    b = p["body"]
    dn = b["dn"]
    parts = [x for x in (
        f"method {b['method']}",
        "transport protection unknown",
        f"from {cip}" if cip else "",
        f"conn {b['conn']}" if b["conn"] else "",
    ) if x]
    for _ in range(p["max_n"]):
        item = {"body": b, "refs": p["refs"], "extra_refs": witness}
        sink.add_finding({
            "rule": "directory.bind_anomaly",
            "severity": "low",
            "outcome": "success",
            "title": f"Simple LDAP bind for {dn}" + (f" from {cip}" if cip else "") + " (transport protection unknown)",
            "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [dn], "addresses": [cip] if cip else [],
            "hosts": [b["host"]] if b["host"] else [],
            "idx": b["idx"], "st": b["st"],
            "criterion": "a named simple LDAP bind with unknown transport protection",
            "detail": "; ".join(parts),
            "values": {"object": [dn]},
            "proof": _proof("simple LDAP bind records", [item]),
        })


def _emit_search(sink: _GraphSink, p: dict, res_body: dict | None, res_refs, *, is_1644: bool) -> None:
    """Emit a directory.recon finding and (only on confirmed success) a searched fact (#200)."""
    b = p["body"]
    cip = p["client_ip"]
    actor_dn = p["actor_dn"]
    rc = b["result"] or (res_body["result"] if res_body else "")
    entries_s = b["entries"] or (res_body["entries"] if res_body else "")
    elapsed_s = b["elapsed"] or (res_body["elapsed"] if res_body else "")
    entries = _int_or_none(entries_s)
    elapsed = _float_or_none(elapsed_s)

    sev, reason = _classify_recon(b, entries, elapsed)
    if not sev:
        return

    if is_1644:
        outcome = "failure" if (rc and rc != "0") else "success"
    elif res_body is not None:
        outcome = "success" if rc == "0" else ("failure" if rc else "unknown")
    else:
        outcome = "unknown"

    if outcome != "success":
        sev = "low"

    who = actor_dn or cip or "an unknown client"
    base = b["base"]
    if outcome == "success":
        title = f"{who} ran directory reconnaissance" + (f" under {base}" if base else "")
    elif outcome == "failure":
        title = f"{who} failed directory reconnaissance query" + (f" under {base}" if base else "")
    else:
        title = f"{who} sent directory reconnaissance query" + (f" under {base}" if base else "") + " (outcome unknown)"

    parts = [x for x in (
        reason,
        f"base {base}" if base else "",
        f"scope {b['scope']}" if b["scope"] else "",
        f"filter {b['filter']}" if b["filter"] else "",
        f"attrs {b['attrs']}" if b["attrs"] else "",
        f"entries {entries}" if entries is not None else "",
        f"elapsed {elapsed_s}" if elapsed_s else "",
        f"from {cip}" if cip else "",
        f"result {rc}" if rc else "",
    ) if x]
    values = {}
    if base:
        values["object"] = [base]
    if b["filter"]:
        values["filter"] = [b["filter"]]
    extra = tuple(p["witness_refs"]) + tuple(res_refs)
    hosts = [h for h in dict.fromkeys((b["host"], b["server"])) if h]

    for _ in range(p["max_n"]):
        item = {"body": b, "refs": p["refs"], "extra_refs": extra}
        sink.add_finding({
            "rule": "directory.recon",
            "severity": sev, "outcome": outcome, "title": title,
            "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": [actor_dn] if actor_dn else [],
            "addresses": [cip] if cip else [],
            "hosts": hosts, "idx": b["idx"], "st": b["st"],
            "criterion": "sensitive credential/delegation/ACL directory query or broad subtree sweep",
            "detail": "; ".join(parts), "values": values,
            "proof": _proof("directory reconnaissance search records", [item]),
        })
        if outcome == "success" and base:
            if actor_dn:
                sink.add_rel("account", actor_dn, "object", base, "searched", b["t"], "directory.recon")
            elif cip:
                sink.add_rel("ip", cip, "object", base, "searched", b["t"], "directory.recon")


def _emit_object_change(sink: _GraphSink, p: dict, res_body: dict | None, res_refs, *, is_ldap: bool) -> None:
    """Emit a directory.object_change finding and (only on confirmed LDAP success) a modified fact (#199)."""
    b = p["body"]
    cip = p["client_ip"]
    actor_dn = p["actor_dn"] if is_ldap else ""
    op_label = b["operation"]
    if is_ldap:
        rc = b["result"] or (res_body["result"] if res_body else "")
        outcome = "success" if rc == "0" else ("failure" if rc else "unknown")
        target_dn = b["dn"]
    else:
        rc = ""
        outcome = "success"
        target_dn = b["dn"] or b["account"]

    privileged = (
        op_label == "DEL"
        or bool(_PRIVILEGED_TARGET_RE.search(f"{target_dn} {b['object_class']}"))
    )
    sev = ("high" if privileged else "medium") if outcome == "success" else "low"

    if is_ldap:
        who = actor_dn or cip or "an unknown client"
        if outcome == "success":
            title = f"{who} ran LDAP {op_label}" + (f" on {target_dn}" if target_dn else "")
        elif outcome == "failure":
            title = f"{who} failed LDAP {op_label}" + (f" on {target_dn}" if target_dn else "")
        else:
            title = f"{who} attempted LDAP {op_label}" + (f" on {target_dn}" if target_dn else "") + " (outcome unknown)"
    else:
        title = f"Directory {op_label}" + (f": {target_dn}" if target_dn else "")

    parts = [x for x in (
        f"operation {op_label}",
        f"dn {target_dn}" if target_dn else "",
        f"object class {b['object_class']}" if b["object_class"] else "",
        f"account {b['account']}" if b["account"] else "",
        f"sid {b['sid']}" if b["sid"] else "",
        f"from {cip}" if cip else "",
        f"server {b['server']}" if b["server"] else "",
        f"result {rc}" if rc else "",
    ) if x]
    values = {}
    if target_dn:
        values["object"] = [target_dn]
    if b["sid"]:
        values["sid"] = [b["sid"]]
    accounts = [a for a in dict.fromkeys((actor_dn, b["account"])) if a]
    hosts = [h for h in dict.fromkeys((b["host"], b["server"])) if h]
    extra = tuple(p["witness_refs"]) + tuple(res_refs)

    for _ in range(p["max_n"]):
        item = {"body": b, "refs": p["refs"], "extra_refs": extra}
        sink.add_finding({
            "rule": "directory.object_change",
            "severity": sev, "outcome": outcome, "title": title,
            "t0": b["t"], "t1": b["t"], "count": 1,
            "accounts": accounts, "addresses": [cip] if cip else [],
            "hosts": hosts, "idx": b["idx"], "st": b["st"],
            "criterion": "an LDAP directory write operation or directory object change record",
            "detail": "; ".join(parts), "values": values,
            "proof": _proof("directory object change records", [item]),
        })
        if outcome == "success" and is_ldap and actor_dn and target_dn:
            sink.add_rel("account", actor_dn, "object", target_dn, "modified", b["t"], op_label)


def _flush_one(db: sqlite3.Connection, sink: _GraphSink, state: _ConnState, p: dict) -> None:
    if p["sub"] == "bind":
        _emit_bind_outcome(db, sink, state, p, None, ())
    elif p["sub"] == "srch":
        _emit_search(sink, p, None, (), is_1644=False)
    elif p["sub"] == "ldap":
        _emit_object_change(sink, p, None, (), is_ldap=True)


def _flush_pending(db: sqlite3.Connection, sink: _GraphSink, state: _ConnState) -> None:
    """Resolve any pending operations left without a RESULT when a connection lifetime closes."""
    for p in state.pending.values():
        _flush_one(db, sink, state, p)
    state.pending.clear()


def _bind_burst_finding(ep: list[dict], *, privileged_single: bool = False) -> dict:
    first, last = ep[0]["body"], ep[-1]["body"]
    n = len(ep)
    ips = sorted({x["client_ip"] for x in ep if x["client_ip"]})
    dns = sorted({x["body"]["dn"] for x in ep if x["body"]["dn"]})
    hosts = sorted({x["body"]["host"] for x in ep if x["body"]["host"]})
    codes = list(dict.fromkeys(x["result"] for x in ep if x["result"]))
    who = dns[0] if len(dns) == 1 else (ips[0] if ips else "an unknown client")
    if privileged_single and n == 1:
        title = f"Failed LDAP bind for privileged DN {who}"
        criterion = "a failed LDAP bind targeting a privileged directory DN"
    else:
        title = f"Failed LDAP binds for {who} ({n}x)"
        criterion = f"at least {BIND_BURST_MIN} failed LDAP binds within a {int(BIND_BURST_GAP)} s rolling window"
    privileged = any(_PRIVILEGED_BIND_RE.search(d) for d in dns)
    sev = "high" if (n >= 5 or privileged) else "medium"
    parts = [x for x in (
        f"bind DNs {', '.join(dns)}" if dns else "",
        f"from {', '.join(ips)}" if ips else "",
        f"result codes {', '.join(codes)}" if codes else "",
    ) if x]
    return {
        "rule": "directory.bind_anomaly",
        "severity": sev, "outcome": "failure", "title": title,
        "t0": first["t"], "t1": last["t"], "count": n,
        "accounts": dns, "addresses": ips, "hosts": hosts,
        "idx": first["idx"], "st": first["st"],
        "criterion": criterion, "detail": "; ".join(parts),
        "values": {"object": dns} if dns else {},
        "proof": _proof("failed LDAP bind records", ep),
    }


class DirectoryAnalyzer(Analyzer):
    name = "directory"
    title = "Directory & LDAP Activity"
    description = "LDAP bind anomalies, sensitive or broad directory reconnaissance, and directory object changes"
    listed = False
    consumes = {"directory": None}
    keeps = ("dir_bind", "dir_search", "dir_change")
    reads_fields = {
        "directory": (
            "time", "conn", "op", "operation", "dn", "base", "scope", "filter", "attrs",
            "result", "entries", "elapsed", "client_ip", "server_ip", "account", "sid",
            "object_class", "server", "method", "transport", "conn_state", "anonymous",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp for directory activity"

    @staticmethod
    def _route(f: dict, src: dict | None = None) -> tuple[str | None, str]:
        op = str(f.get("operation") or "").strip()
        if not op and f.get("conn") and str(f.get("result") or "").strip().isdecimal():
            op = "RESULT"
        if op in _LDAP_BIND_OPS:
            sub = "conn" if op == "connection" else op.lower()
            return "dir_bind", sub
        if op == "SRCH":
            src_op = str((src or {}).get("operation") or "").lower().rsplit(".", 1)[-1]
            is_1644 = not str(f.get("op") or "").strip() and src_op in ("eventid", "eventcode", "event_id", "code")
            return "dir_search", "srch_1644" if is_1644 else "srch"
        if op in _LDAP_CHANGE_OPS:
            return "dir_change", "ldap"
        if op.lower() in _OBJECT_MUTATION_OPS:
            return "dir_change", "monitor"
        return None, ""

    def wants(self, r):
        if not super().wants(r):
            return False
        kind, _ = self._route(r["fields"], r.get("src"))
        return kind is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up (#201)."""
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kind_fam" not in have:
            return False
        for (act,) in con.execute("SELECT DISTINCT action FROM kind_fam WHERE fam='directory'"):
            if act in _COMPATIBLE_DIR_ACTIONS or (act or "").lower() in _OBJECT_MUTATION_OPS:
                return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        kind, sub = self._route(f, r.get("src"))
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        op_verb = str(f.get("operation") or ("RESULT" if sub == "result" else "")).strip()
        conn = str(f.get("conn") or "").strip()
        dn = _mask(f.get("dn"))
        base = _mask(f.get("base"))
        client_ip = _ip(f.get("client_ip"))
        account = _mask(f.get("account"))
        keys = {
            "principal": (dn or account or client_ip).lower() or None,
            "session": self.scoped(con, "conn", conn) if conn else None,
            "object": self.scoped(con, "object", dn or base) if (dn or base) else None,
        }
        body = {
            "t": r["t"], "idx": r["idx"], "st": r["st"], "host": _mask(r.get("host")),
            "rec": _record(r), "sub": sub, "operation": op_verb,
            "conn": conn, "op": str(f.get("op") or "").strip(),
            "dn": dn, "base": base, "scope": str(f.get("scope") or "").strip(),
            "filter": _mask(f.get("filter")), "attrs": _mask(f.get("attrs")),
            "result": str(f.get("result") or "").strip(),
            "entries": str(f.get("entries") or "").strip(),
            "elapsed": str(f.get("elapsed") or "").strip(),
            "client_ip": client_ip, "server_ip": _ip(f.get("server_ip")),
            "account": account, "sid": str(f.get("sid") or "").strip(),
            "object_class": _mask(f.get("object_class")), "server": _mask(f.get("server")),
            "method": str(f.get("method") or "").strip(),
            "transport": str(f.get("transport") or "").strip(),
            "conn_state": str(f.get("conn_state") or "").strip(),
            "anonymous": str(f.get("anonymous") or "").strip(),
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> None:
        """Spool deduplicated observations into an indexed temp SQLite database."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, sub_ord INTEGER, idx TEXT, st TEXT, "
            "host TEXT, conn TEXT, op TEXT, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
            "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
            "CREATE TABLE failed_bind(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, host TEXT, "
            "grp_ip TEXT, grp_dn TEXT, t REAL, rec TEXT, result TEXT, body TEXT, refs TEXT, extra_refs TEXT);"
            "CREATE INDEX idx_stream ON grp(idx, st, host, conn, t, sub_ord, seq);"
            "CREATE INDEX idx_monitor ON grp(kind, sub, idx, st, host, t, rec);"
            "CREATE INDEX idx_fb ON failed_bind(idx, st, host, grp_ip, grp_dn, t, rec);"
        )
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
            sub = b["sub"]
            cstate = b.get("conn_state") or ""
            ord_key = cstate if (sub == "conn" and cstate in ("open", "closed")) else sub
            sub_ord = _SUB_ORDER.get(ord_key, 2)
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, sub_ord, idx, st, host, conn, op, t, rec, seq, body) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, sub, sub_ord, b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"],
                 b["rec"], seq, json.dumps(b, sort_keys=True)),
            )
            db.execute(
                "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                (k, o["eid"]),
            )
            db.execute(
                "INSERT OR IGNORE INTO prf(k, eid, ref) VALUES (?,?,?)",
                (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
            )

    @staticmethod
    def _refs_and_n(db: sqlite3.Connection, k: str) -> tuple[tuple[tuple[str, str], ...], int]:
        refs = tuple(db.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,)).fetchall())
        max_n = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
        return refs, max_n

    def _pass_connections(self, db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream LDAP connection lifecycles one (idx, st, host, conn) at a time in O(1) memory (#199, #207, #211)."""
        cur_conn = None
        state = _ConnState()
        for k, sub, body_s in db.execute(
            "SELECT k, sub, body FROM grp WHERE sub != 'monitor' ORDER BY idx, st, host, conn, t, sub_ord, seq"
        ):
            b = json.loads(body_s)
            refs, max_n = self._refs_and_n(db, k)
            ckey = (b["idx"], b["st"], b["host"], b["conn"])
            if ckey != cur_conn:
                _flush_pending(db, sink, state)
                state.reset()
                cur_conn = ckey
            elif state.last_t is not None and (b["t"] - state.last_t) > RESULT_MATCH_GAP:
                _flush_pending(db, sink, state)
                state.reset()
            state.last_t = b["t"]
            self._step_connection(db, sink, state, sub, b, refs, max_n)
        _flush_pending(db, sink, state)

    @staticmethod
    def _step_connection(db: sqlite3.Connection, sink: _GraphSink, state: _ConnState, sub: str,
                         b: dict, refs, max_n: int) -> None:
        if sub == "srch_1644":
            p = {"sub": "srch_1644", "body": b, "refs": refs, "max_n": max_n,
                 "client_ip": b["client_ip"] or state.client_ip, "actor_dn": b["dn"], "witness_refs": ()}
            _emit_search(sink, p, None, (), is_1644=True)
            return

        if sub == "conn":
            cstate = b.get("conn_state") or ""
            if cstate == "open":
                _flush_pending(db, sink, state)
                state.reset()
                state.client_ip, state.server_ip = b["client_ip"], b["server_ip"]
                state.tls = _is_tls(b["transport"])
                state.conn_refs = list(refs)
                state.last_t = b["t"]
            elif cstate == "closed":
                _flush_pending(db, sink, state)
                state.reset()
            else:
                if b["client_ip"] and not state.client_ip:
                    state.client_ip = b["client_ip"]
                if _is_tls(b["transport"]):
                    state.tls = True
                state.conn_refs.extend(refs)
            return

        if sub == "unbind":
            _flush_pending(db, sink, state)
            state.reset()
            return

        op = b["op"]
        if sub == "result":
            p = state.pending.pop(op, None) if op else None
            if p is not None:
                if p["sub"] == "bind":
                    _emit_bind_outcome(db, sink, state, p, b, refs)
                elif p["sub"] == "srch":
                    _emit_search(sink, p, b, refs, is_1644=False)
                elif p["sub"] == "ldap":
                    _emit_object_change(sink, p, b, refs, is_ldap=True)
            elif b["result"] == "49":
                cip = b["client_ip"] or state.client_ip
                _record_failed_bind(db, b, cip, b["result"], refs, tuple(state.conn_refs), max_n)
            return

        if sub == "bind":
            state.invalidate_auth()
            p = {"sub": "bind", "body": b, "refs": refs, "max_n": max_n,
                 "client_ip": b["client_ip"] or state.client_ip,
                 "tls": state.tls or _is_tls(b["transport"]),
                 "witness_refs": list(state.conn_refs)}
            if op:
                if prev := state.pending.pop(op, None):
                    _flush_one(db, sink, state, prev)
                state.pending[op] = p
            else:
                _emit_bind_outcome(db, sink, state, p, None, ())
            return

        # sub in ("srch", "ldap")
        actor_dn = (b["dn"] or state.bound_dn) if sub == "srch" else state.bound_dn
        witness = list(state.conn_refs) + (list(state.bind_refs) if actor_dn and actor_dn == state.bound_dn else [])
        p = {"sub": sub, "body": b, "refs": refs, "max_n": max_n,
             "client_ip": b["client_ip"] or state.client_ip, "actor_dn": actor_dn, "witness_refs": witness}
        if op:
            if prev := state.pending.pop(op, None):
                _flush_one(db, sink, state, prev)
            state.pending[op] = p
        elif sub == "srch":
            _emit_search(sink, p, None, (), is_1644=False)
        else:
            _emit_object_change(sink, p, None, (), is_ldap=True)

    def _pass_monitor_changes(self, db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream AD object change monitor mutations (non-LDAP)."""
        for k, body_s in db.execute(
            "SELECT k, body FROM grp WHERE kind='dir_change' AND sub='monitor' ORDER BY idx, st, host, t, rec"
        ):
            b = json.loads(body_s)
            refs, max_n = self._refs_and_n(db, k)
            p = {"sub": "monitor", "body": b, "refs": refs, "max_n": max_n,
                 "client_ip": b["client_ip"], "actor_dn": "", "witness_refs": ()}
            _emit_object_change(sink, p, None, (), is_ldap=False)

    @staticmethod
    def _pass_failed_binds(db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream spooled failed binds by (idx, st, host, client_ip, dn) with exact 3600s rolling window (#206, #207)."""
        if not sink.want_findings:
            return
        cur_key = None
        win: deque[dict] = deque()
        active: list[dict] = []
        emitted_ids: set[int] = set()
        priv_seen: list[dict] = []

        def _flush_group():
            nonlocal active, priv_seen
            if active:
                sink.add_finding(_bind_burst_finding(active))
                active = []
            for item in priv_seen:
                if item["id"] not in emitted_ids:
                    sink.add_finding(_bind_burst_finding([item], privileged_single=True))
            win.clear()
            emitted_ids.clear()
            priv_seen = []

        for rid, idx, st, host, grp_ip, grp_dn, t, rec, rc, body_s, refs_s, extra_s in db.execute(
            "SELECT id, idx, st, host, grp_ip, grp_dn, t, rec, result, body, refs, extra_refs "
            "FROM failed_bind ORDER BY idx, st, host, grp_ip, grp_dn, t, rec, id"
        ):
            gkey = (idx, st, host, grp_ip, grp_dn)
            if gkey != cur_key:
                _flush_group()
                cur_key = gkey
            item = {
                "id": rid, "body": json.loads(body_s), "client_ip": grp_ip, "result": rc,
                "refs": [tuple(x) for x in json.loads(refs_s)],
                "extra_refs": [tuple(x) for x in json.loads(extra_s)],
            }
            if grp_dn and _PRIVILEGED_BIND_RE.search(grp_dn):
                priv_seen.append(item)
            if active and (t - active[-1]["body"]["t"]) > BIND_BURST_GAP:
                sink.add_finding(_bind_burst_finding(active))
                active = []
            while win and (t - win[0]["body"]["t"]) > BIND_BURST_GAP:
                win.popleft()
            win.append(item)
            if len(win) >= BIND_BURST_MIN:
                for w_item in win:
                    if w_item["id"] not in emitted_ids:
                        emitted_ids.add(w_item["id"])
                        active.append(w_item)
        _flush_group()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        sink = _GraphSink(want_findings=want_findings, want_facts=want_facts)
        with tempfile.TemporaryDirectory(prefix="sv-directory-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "dir.db"))
            try:
                self._build_db(db, entities_dir)
                self._pass_connections(db, sink)
                self._pass_monitor_changes(db, sink)
                self._pass_failed_binds(db, sink)
            finally:
                db.close()
        sink.findings.sort(key=lambda f: (f["t0"] is None, f["t0"] or 0.0, f["rule"], f["title"]))
        return sink.findings, (list(sink.ents.values()), list(sink.rels.values()))

    def findings_and_facts(self, entities_dir):
        """Single-pass report interface: builds the temp SQLite DB once per report (#207)."""
        return self._scan(entities_dir, want_findings=True, want_facts=True)

    def findings(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=False)[0]

    def facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=False, want_facts=True)[1]


ANALYZER = DirectoryAnalyzer()
