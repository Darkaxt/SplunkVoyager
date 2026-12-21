"""Module 8, Directory & LDAP Activity (docs/modules/directory.md): built-in typed analyzer (4i) over
Directory family records (voyager/families/directory.py v2: 389/OpenLDAP access logs, AD Event 1644
search diagnostics, and directory object change records).

Answers: where LDAP bind anomalies occurred (`directory.bind_anomaly`), where sensitive or broad
directory reconnaissance ran (`directory.recon`), and what directory objects were changed
(`directory.object_change`). Correlates multi-line LDAP `connection` -> `BIND`/`SRCH`/`MOD` ->
`RESULT` lifecycles per `(idx, st, host, conn[, op])` on disk-backed SQLite.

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

_LDAP_BIND_OPS = frozenset({"connection", "BIND", "RESULT"})
_LDAP_CHANGE_OPS = frozenset({"ADD", "MOD", "DEL", "MODRDN"})
_OBJECT_MUTATION_OPS = frozenset({
    "object add", "object modify", "object delete", "object update",
    "object created", "object modified", "object deleted", "object updated",
    "object rename", "object renamed", "object move", "object moved",
})

# High-signal directory reconnaissance filters and attributes (SPN/Kerberoast, LAPS, UAC, delegation,
# adminCount, sIDHistory, ACLs, password attributes, trusts, GPOs, privileged groups)
_SENSITIVE_RECON_RE = re.compile(
    r"(?i)(?:"
    r"servicePrincipalName"
    r"|ms-Mcs-AdmPwd|msLAPS-"
    r"|userAccountControl"
    r"|adminCount\s*=\s*1|adminCount\b"
    r"|msDS-AllowedToDelegateTo|msDS-AllowedToActOnBehalfOfOtherIdentity"
    r"|sIDHistory"
    r"|ntSecurityDescriptor"
    r"|userPassword|unixUserPassword|unicodePwd|lmPwdHistory|ntPwdHistory"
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

# Time windows & thresholds (criteria, never numeric output caps)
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


def _op_num(v: str) -> int:
    s = (v or "").strip()
    return int(s) if s.isascii() and s.isdecimal() else -1


def _proof(what: str, items: list[dict]) -> list[dict]:
    by_src: dict[str, list[dict]] = {}
    for item in items:
        b = item["body"]
        src = f"{b['idx']} · {b['st']}" if b["idx"] and b["st"] else (b["st"] or "directory")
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
            for eid_hex, ref_hex in g.get("extra_refs", ()):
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
            "object_class", "server",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp for directory activity"

    @staticmethod
    def _route(f: dict) -> tuple[str | None, str]:
        """Return (observation_kind, subkind) or (None, '') for passive/ignored directory records."""
        op = str(f.get("operation") or "").strip()
        if not op and f.get("conn") and str(f.get("result") or "").strip().isdecimal():
            op = "RESULT"
        if op in _LDAP_BIND_OPS:
            sub = "conn" if op == "connection" else op.lower()
            return "dir_bind", sub
        if op == "SRCH":
            return "dir_search", "srch"
        if op in _LDAP_CHANGE_OPS:
            return "dir_change", "ldap"
        if op.lower() in _OBJECT_MUTATION_OPS:
            return "dir_change", "monitor"
        return None, ""

    def wants(self, r):
        if not super().wants(r):
            return False
        kind, _ = self._route(r["fields"])
        return kind is not None

    def observe(self, con, run, r):
        f = r["fields"]
        kind, sub = self._route(f)
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        op_verb = str(f.get("operation") or ("RESULT" if sub == "result" else "")).strip()
        conn = str(f.get("conn") or "").strip()
        op_id = str(f.get("op") or "").strip()
        dn = _mask(f.get("dn"))
        base = _mask(f.get("base"))
        scope = str(f.get("scope") or "").strip()
        flt = _mask(f.get("filter"))
        attrs = _mask(f.get("attrs"))
        result = str(f.get("result") or "").strip()
        entries = str(f.get("entries") or "").strip()
        elapsed = str(f.get("elapsed") or "").strip()
        client_ip = _ip(f.get("client_ip"))
        server_ip = _ip(f.get("server_ip"))
        account = _mask(f.get("account"))
        sid = str(f.get("sid") or "").strip()
        object_class = _mask(f.get("object_class"))
        server = _mask(f.get("server"))

        keys = {
            "principal": (dn or account or client_ip).lower() or None,
            "session": self.scoped(con, "conn", conn) if conn else None,
            "object": self.scoped(con, "object", dn or base) if (dn or base) else None,
        }
        body = {
            "t": r["t"],
            "idx": r["idx"],
            "st": r["st"],
            "host": _mask(r.get("host")),
            "rec": _record(r),
            "sub": sub,
            "operation": op_verb,
            "conn": conn,
            "op": op_id,
            "dn": dn,
            "base": base,
            "scope": scope,
            "filter": flt,
            "attrs": attrs,
            "result": result,
            "entries": entries,
            "elapsed": elapsed,
            "client_ip": client_ip,
            "server_ip": server_ip,
            "account": account,
            "sid": sid,
            "object_class": object_class,
            "server": server,
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> None:
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, idx TEXT, st TEXT, host TEXT, "
            "conn TEXT, op TEXT, t REAL, rec TEXT, body TEXT);"
            "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
            "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
            "CREATE INDEX idx_kind_t ON grp(kind, sub, idx, st, host, t, rec);"
            "CREATE INDEX idx_conn_sub ON grp(idx, st, host, conn, sub, t, rec);"
            "CREATE INDEX idx_conn_op ON grp(idx, st, host, conn, op, sub, t, rec);"
        )
        for o in self.observations(entities_dir):
            okind = o["kind"]
            b = o["body"]
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, idx, st, host, conn, op, t, rec, body) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, b["sub"], b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"],
                 b["rec"], json.dumps(b, sort_keys=True)),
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
    def _refs_of(db: sqlite3.Connection, k: str) -> tuple[tuple[str, str], ...]:
        return tuple(db.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,)).fetchall())

    @staticmethod
    def _max_n(db: sqlite3.Connection, k: str) -> int:
        return db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1

    def _correlate_helpers(self, db: sqlite3.Connection):
        """Return (conn_endpoints, match_result, bound_dn_at) backed by indexed SQLite lookups."""
        conn_cache: dict[tuple[str, str, str, str], tuple[str, str]] = {}

        def conn_endpoints(idx: str, st: str, host: str, conn: str) -> tuple[str, str]:
            if not conn:
                return "", ""
            ck = (idx, st, host, conn)
            hit = conn_cache.get(ck)
            if hit is not None:
                return hit
            cip, sip = "", ""
            for (body_s,) in db.execute(
                "SELECT body FROM grp WHERE idx=? AND st=? AND host=? AND conn=? AND sub='conn' ORDER BY t, rec",
                (idx, st, host, conn),
            ):
                cb = json.loads(body_s)
                if not cip and cb["client_ip"]:
                    cip = cb["client_ip"]
                if not sip and cb["server_ip"]:
                    sip = cb["server_ip"]
                if cip and sip:
                    break
            conn_cache[ck] = (cip, sip)
            return cip, sip

        def match_result(idx: str, st: str, host: str, conn: str, op: str, t: float):
            if not (conn and op):
                return None
            row = db.execute(
                "SELECT k, body FROM grp WHERE idx=? AND st=? AND host=? AND conn=? AND op=? "
                "AND sub='result' AND t >= ? AND t <= ? ORDER BY t, rec LIMIT 1",
                (idx, st, host, conn, op, t, t + RESULT_MATCH_GAP),
            ).fetchone()
            if not row:
                return None
            rk, rbody_s = row
            return rk, json.loads(rbody_s), self._refs_of(db, rk)

        # Successful BIND timeline per connection, computed lazily and cached per conn
        bind_cache: dict[tuple[str, str, str, str], list[tuple[float, int, str]]] = {}

        def bound_dn_at(idx: str, st: str, host: str, conn: str, op: str, t: float) -> str:
            if not conn:
                return ""
            ck = (idx, st, host, conn)
            tl = bind_cache.get(ck)
            if tl is None:
                tl = []
                for (body_s,) in db.execute(
                    "SELECT body FROM grp WHERE idx=? AND st=? AND host=? AND conn=? AND sub='bind' "
                    "ORDER BY t, rec",
                    (idx, st, host, conn),
                ):
                    bb = json.loads(body_s)
                    res = match_result(idx, st, host, conn, bb["op"], bb["t"])
                    if res and res[1]["result"] == "0":
                        tl.append((bb["t"], _op_num(bb["op"]), bb["dn"]))
                tl.sort(key=lambda x: (x[0], x[1]))
                bind_cache[ck] = tl
            cur_op = _op_num(op)
            dn = ""
            for bt, bop, bdn in tl:
                if bt < t or (bt == t and (bop < 0 or cur_op < 0 or bop <= cur_op)):
                    dn = bdn
                else:
                    break
            return dn

        return conn_endpoints, match_result, bound_dn_at

    @staticmethod
    def _classify_recon(b: dict, entries: int | None, elapsed: float | None) -> tuple[str | None, str]:
        """Return (severity, reason) if a search is reconnaissance, else (None, '')."""
        text = f"{b['filter']} {b['attrs']}"
        if _SENSITIVE_RECON_RE.search(text):
            return "high", "sensitive credential, delegation, ACL, or privileged attribute/filter query"
        if entries is not None and entries >= SWEEP_ENTRIES_HIGH:
            return "medium", f"broad directory sweep returning {entries} entries"
        if _WILDCARD_FILTER_RE.match(b["filter"] or ""):
            if (entries is not None and entries >= SWEEP_ENTRIES_WILDCARD) or (
                elapsed is not None and elapsed >= SWEEP_ELAPSED_MS_WILDCARD
            ):
                return "medium", "broad wildcard directory sweep"
        return None, ""

    @staticmethod
    def _bind_burst_finding(ep: list[dict]) -> dict:
        first, last = ep[0]["body"], ep[-1]["body"]
        n = len(ep)
        ips = sorted({x["client_ip"] for x in ep if x["client_ip"]})
        dns = sorted({x["body"]["dn"] for x in ep if x["body"]["dn"]})
        hosts = sorted({x["body"]["host"] for x in ep if x["body"]["host"]})
        codes = list(dict.fromkeys(x["result"] for x in ep if x["result"]))
        who = dns[0] if len(dns) == 1 else (ips[0] if ips else "an unknown client")
        if n == 1:
            title = f"Failed LDAP bind for privileged DN {who}"
        else:
            title = f"Failed LDAP binds for {who} ({n}x)"
        privileged = any(_PRIVILEGED_BIND_RE.search(d) for d in dns)
        sev = "high" if (n >= 5 or privileged) else "medium"
        parts = [x for x in (
            f"bind DNs {', '.join(dns)}" if dns else "",
            f"from {', '.join(ips)}" if ips else "",
            f"result codes {', '.join(codes)}" if codes else "",
        ) if x]
        return {
            "rule": "directory.bind_anomaly",
            "severity": sev,
            "outcome": "failure",
            "title": title,
            "t0": first["t"],
            "t1": last["t"],
            "count": n,
            "accounts": dns,
            "addresses": ips,
            "hosts": hosts,
            "idx": first["idx"],
            "st": first["st"],
            "criterion": f"at least {BIND_BURST_MIN} failed LDAP binds within {int(BIND_BURST_GAP)} s or failed privileged bind",
            "detail": "; ".join(parts),
            "proof": _proof("failed LDAP bind records", ep),
        }

    def _scan_all(self, entities_dir):
        """Run correlated analysis over disk-backed SQLite and return (findings, entities, relations)."""
        findings: list[dict] = []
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

        with tempfile.TemporaryDirectory(prefix="sv-directory-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "dir.db"))
            try:
                self._build_db(db, entities_dir)
                conn_endpoints, match_result, bound_dn_at = self._correlate_helpers(db)

                # 1) Binds: anonymous binds + failed bind bursts
                matched_result_keys: set[str] = set()
                failed_binds: list[dict] = []
                for k, body_s in db.execute(
                    "SELECT k, body FROM grp WHERE kind='dir_bind' AND sub='bind' ORDER BY idx, st, host, t, rec"
                ):
                    b = json.loads(body_s)
                    refs = self._refs_of(db, k)
                    max_n = self._max_n(db, k)
                    cip, _ = conn_endpoints(b["idx"], b["st"], b["host"], b["conn"])
                    cip = b["client_ip"] or cip
                    res = match_result(b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"])
                    rc = ""
                    extra_refs: tuple[tuple[str, str], ...] = ()
                    if res:
                        rk, rb, extra_refs = res
                        matched_result_keys.add(rk)
                        rc = rb["result"]

                    if not b["dn"] and rc in ("", "0"):
                        out = "success" if rc == "0" else "unknown"
                        for _ in range(max_n):
                            item = {"body": b, "refs": refs, "extra_refs": extra_refs, "client_ip": cip, "result": rc}
                            parts = [x for x in (
                                f"from {cip}" if cip else "",
                                f"conn {b['conn']}" if b["conn"] else "",
                                f"result {rc}" if rc else "no RESULT record",
                            ) if x]
                            findings.append({
                                "rule": "directory.bind_anomaly",
                                "severity": "medium" if out == "success" else "low",
                                "outcome": out,
                                "title": f"Anonymous LDAP bind" + (f" from {cip}" if cip else ""),
                                "t0": b["t"],
                                "t1": b["t"],
                                "count": 1,
                                "accounts": [],
                                "addresses": [cip] if cip else [],
                                "hosts": [b["host"]] if b["host"] else [],
                                "idx": b["idx"],
                                "st": b["st"],
                                "criterion": "an anonymous LDAP bind (empty bind DN)",
                                "detail": "; ".join(parts),
                                "proof": _proof("anonymous LDAP bind records", [item]),
                            })
                    elif rc and rc != "0":
                        for _ in range(max_n):
                            failed_binds.append({
                                "body": b, "refs": refs, "extra_refs": extra_refs,
                                "client_ip": cip, "result": rc,
                            })

                # Unmatched RESULT err=49 (invalidCredentials) when BIND line was not captured
                for k, body_s in db.execute(
                    "SELECT k, body FROM grp WHERE kind='dir_bind' AND sub='result' ORDER BY idx, st, host, t, rec"
                ):
                    if k in matched_result_keys:
                        continue
                    b = json.loads(body_s)
                    if b["result"] != "49":
                        continue
                    refs = self._refs_of(db, k)
                    max_n = self._max_n(db, k)
                    cip, _ = conn_endpoints(b["idx"], b["st"], b["host"], b["conn"])
                    cip = b["client_ip"] or cip
                    for _ in range(max_n):
                        failed_binds.append({
                            "body": b, "refs": refs, "extra_refs": (),
                            "client_ip": cip, "result": b["result"],
                        })

                failed_binds.sort(key=lambda x: (
                    x["body"]["idx"], x["body"]["st"], x["body"]["host"],
                    (x["client_ip"] or x["body"]["dn"]).lower(),
                    x["body"]["t"], x["body"]["rec"],
                ))
                cur_key = None
                cur_ep: list[dict] = []

                def _flush_bind(ep: list[dict]):
                    if not ep:
                        return
                    privileged = any(_PRIVILEGED_BIND_RE.search(x["body"]["dn"]) for x in ep if x["body"]["dn"])
                    if len(ep) >= BIND_BURST_MIN or privileged:
                        findings.append(self._bind_burst_finding(ep))

                for item in failed_binds:
                    b = item["body"]
                    key = (b["idx"], b["st"], b["host"], (item["client_ip"] or b["dn"]).lower())
                    if cur_ep and (key != cur_key or (b["t"] - cur_ep[-1]["body"]["t"]) > BIND_BURST_GAP):
                        _flush_bind(cur_ep)
                        cur_ep = []
                    cur_key = key
                    cur_ep.append(item)
                _flush_bind(cur_ep)

                # 2) Directory reconnaissance (LDAP SRCH + AD Event 1644)
                for k, body_s in db.execute(
                    "SELECT k, body FROM grp WHERE kind='dir_search' ORDER BY idx, st, host, t, rec"
                ):
                    b = json.loads(body_s)
                    refs = self._refs_of(db, k)
                    max_n = self._max_n(db, k)
                    cip, _ = conn_endpoints(b["idx"], b["st"], b["host"], b["conn"])
                    cip = b["client_ip"] or cip
                    actor_dn = b["dn"] or bound_dn_at(b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"])
                    res = match_result(b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"])
                    rc = b["result"]
                    entries_s = b["entries"]
                    elapsed_s = b["elapsed"]
                    extra_refs = ()
                    if res:
                        _, rb, extra_refs = res
                        rc = rc or rb["result"]
                        entries_s = entries_s or rb["entries"]
                        elapsed_s = elapsed_s or rb["elapsed"]

                    entries = _int_or_none(entries_s)
                    elapsed = _float_or_none(elapsed_s)
                    sev, reason = self._classify_recon(b, entries, elapsed)
                    if not sev:
                        continue

                    if rc:
                        outcome = "success" if rc == "0" else "failure"
                    elif entries is not None or elapsed is not None:
                        # Single-event AD Event 1644 diagnostic carries returned entry count / duration directly
                        outcome = "success"
                    else:
                        outcome = "unknown"

                    if outcome != "success":
                        sev = "low"

                    who = actor_dn or cip or "an unknown client"
                    base = b["base"]
                    title = f"{who} ran directory reconnaissance" + (f" under {base}" if base else "")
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
                    accounts = [actor_dn] if actor_dn else []
                    addrs = [cip] if cip else []
                    hosts = [h for h in dict.fromkeys((b["host"], b["server"])) if h]

                    for _ in range(max_n):
                        item = {"body": b, "refs": refs, "extra_refs": extra_refs}
                        findings.append({
                            "rule": "directory.recon",
                            "severity": sev,
                            "outcome": outcome,
                            "title": title,
                            "t0": b["t"],
                            "t1": b["t"],
                            "count": 1,
                            "accounts": accounts,
                            "addresses": addrs,
                            "hosts": hosts,
                            "idx": b["idx"],
                            "st": b["st"],
                            "criterion": "sensitive credential/delegation/ACL directory query or broad subtree sweep",
                            "detail": "; ".join(parts),
                            "proof": _proof("directory reconnaissance search records", [item]),
                        })
                        if outcome == "success" and base:
                            if actor_dn:
                                _rel(_ent("account", actor_dn), _ent("object", base), "searched", b["t"], "directory.recon")
                            elif cip:
                                _rel(_ent("ip", cip), _ent("object", base), "searched", b["t"], "directory.recon")

                # 3) Directory object changes (LDAP ADD/MOD/DEL/MODRDN + AD object change monitor)
                for k, body_s in db.execute(
                    "SELECT k, body FROM grp WHERE kind='dir_change' ORDER BY idx, st, host, t, rec"
                ):
                    b = json.loads(body_s)
                    refs = self._refs_of(db, k)
                    max_n = self._max_n(db, k)
                    sub = b["sub"]
                    extra_refs = ()
                    if sub == "ldap":
                        cip, _ = conn_endpoints(b["idx"], b["st"], b["host"], b["conn"])
                        cip = b["client_ip"] or cip
                        actor_dn = bound_dn_at(b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"])
                        res = match_result(b["idx"], b["st"], b["host"], b["conn"], b["op"], b["t"])
                        rc = b["result"]
                        if res:
                            _, rb, extra_refs = res
                            rc = rc or rb["result"]
                        if rc == "0":
                            outcome = "success"
                        elif rc:
                            outcome = "failure"
                        else:
                            outcome = "unknown"
                        target_dn = b["dn"]
                        op_label = b["operation"]
                    else:
                        cip = b["client_ip"]
                        actor_dn = ""
                        rc = ""
                        outcome = "success"
                        target_dn = b["dn"] or b["account"]
                        op_label = b["operation"]

                    privileged = (
                        b["operation"] == "DEL"
                        or bool(_PRIVILEGED_TARGET_RE.search(f"{target_dn} {b['object_class']}"))
                    )
                    if outcome == "success":
                        sev = "high" if privileged else "medium"
                    else:
                        sev = "low"

                    if sub == "ldap":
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
                    accounts = [a for a in dict.fromkeys((actor_dn, b["account"])) if a]
                    addrs = [cip] if cip else []
                    hosts = [h for h in dict.fromkeys((b["host"], b["server"])) if h]

                    for _ in range(max_n):
                        item = {"body": b, "refs": refs, "extra_refs": extra_refs}
                        findings.append({
                            "rule": "directory.object_change",
                            "severity": sev,
                            "outcome": outcome,
                            "title": title,
                            "t0": b["t"],
                            "t1": b["t"],
                            "count": 1,
                            "accounts": accounts,
                            "addresses": addrs,
                            "hosts": hosts,
                            "idx": b["idx"],
                            "st": b["st"],
                            "criterion": "an LDAP directory write operation or directory object change record",
                            "detail": "; ".join(parts),
                            "proof": _proof("directory object change records", [item]),
                        })
                        if outcome == "success" and sub == "ldap" and actor_dn and target_dn:
                            _rel(_ent("account", actor_dn), _ent("object", target_dn), "modified", b["t"], op_label)
            finally:
                db.close()

        findings.sort(key=lambda f: (f["t0"] is None, f["t0"] or 0.0, f["rule"], f["title"]))
        return findings, list(ents.values()), list(rels.values())

    def findings(self, entities_dir):
        fs, _, _ = self._scan_all(entities_dir)
        return fs

    def facts(self, entities_dir):
        _, ents, rels = self._scan_all(entities_dir)
        return ents, rels


ANALYZER = DirectoryAnalyzer()
