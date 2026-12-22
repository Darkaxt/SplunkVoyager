"""Stage B1: Typed command observable extraction and correlation against retained evidence.

Extracts typed observables (IP, domain, URL, path, hash, account, share, service, task, registry, script)
from masked and safely decoded command variants. Correlates against earlier and later retained evidence
via an O(N) inverted index over real production structures (ev_model observations, out_eps, kerberos_analysis,
http_analysis['items'], windows_analysis['logon_chains'/'applocker'], model['creds'], aggregate logon_rows).

Strict attribution guards:
- No time-only attribution and no title-substring inference of observed effects.
- Aggregate logon_rows ({ok, bad, locked, t0, t1}) are context only, never individual outcome or failure proofs.
- Qualified observed effects and correlated failures require concrete per-instance time windows
  ([attempt, attempt + 120s], association not causation) plus typed identity/role match and independent-evidence deduplication.
- Only proven clear password exposures (creds.CLEAR, not non_secret/token/masked) imply credential leaks.
- High-cardinality generic/system accounts are excluded from fan-out indexing.
- Stage C parent/descendant process reconstruction is explicitly marked 'unknown' when not supplied.
"""
import re
from .command_spool import proofs
from .temporal.observations import _norm_session_id
from collections import defaultdict

from voyager.analyzers.incident import creds as _cr
from voyager.analyzers.incident.temporal.vocab import (
    OUTCOME_EFFECT,
    OUTCOME_FAILED,
)
from voyager.analyzers.incident.win_match import _norm_host, _norm_logon_id

_INSTANCE_POST_S = 120.0

_GENERIC_ACCTS = {
    "", "-", "none", "unknown", "not named", "system", "local service", "network service",
    "anonymous logon", "nt authority\\system", "root", "nobody",
}

_CLEAR_VERDICTS = {
    str(getattr(_cr, "CLEAR", "clear")).strip().lower(),
    "clear",
    "clear password",
    "cleartext",
}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>|;)]+", re.I)
_DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", re.I)
_UNC_RE = re.compile(r"\\\\([A-Za-z0-9_.-]+)\\([A-Za-z0-9_.$ -]+)")
_WIN_PATH_RE = re.compile(r"\b([A-Za-z]:\\[^\s\"'<>|;]+)")
_UNIX_PATH_RE = re.compile(r"(?:^|\s)(/(?:tmp|var|etc|opt|home|root|usr|bin|sbin)/[^\s\"'<>|;]+)")
_HASH_RE = re.compile(r"\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
_SCRIPT_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.(?:ps1|psm1|bat|cmd|vbs|js|jse|wsf|sh|py|pl|rb))\b", re.I)
_REG_RE = re.compile(r"\b((?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)\\[^\s\"'<>|;]+)", re.I)
_TASK_RE = re.compile(r"(?i)(?:schtasks\b[^\n;|&]*?/tn\s+|register-scheduledtask\b[^\n;|&]*?-taskname\s+)['\"]?([^\s'\";|&]+)['\"]?")
_SVC_RE = re.compile(r"(?i)(?:\bsc(?:\.exe)?\s+(?:create|config|start|stop|delete)\s+|new-service\b[^\n;|&]*?-name\s+)['\"]?([^\s'\";|&]+)['\"]?")

_NON_DOMAIN_EXTS = {
    "exe", "dll", "ps1", "psm1", "bat", "cmd", "vbs", "js", "sh", "py", "txt", "log", "csv",
    "json", "xml", "yml", "yaml", "ini", "cfg", "conf", "zip", "tar", "gz", "msi", "cab",
    "tmp", "dat", "db", "sqlite", "xlsx", "pdf", "html", "htm", "doc", "docx", "png", "jpg",
}


def _norm_acct(val: str) -> str:
    s = str(val or "").strip().lower()
    if s in _GENERIC_ACCTS:
        return ""
    return "" if s in _GENERIC_ACCTS else s


def _extract_from_text(text: str, *, from_decoded: bool, role: str, out: list, seen: set):
    s = str(text or "")
    if not s:
        return

    def _add(typ: str, val: str):
        nv = str(val or "").strip().lower()
        if not nv or len(nv) < 2:
            return
        key = (typ, nv, from_decoded)
        if key in seen:
            return
        seen.add(key)
        out.append({"type": typ, "value": nv, "from_decoded": from_decoded, "role": role})

    for m in _URL_RE.finditer(s):
        url = m.group(0).rstrip(".,;)")
        _add("url", url)
        host_part = url.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]
        if _IP_RE.fullmatch(host_part):
            _add("ip", host_part)
        elif "." in host_part:
            _add("domain", host_part)
    for m in _IP_RE.finditer(s):
        _add("ip", m.group(0))
    for m in _UNC_RE.finditer(s):
        _add("share", f"\\\\{m.group(1)}\\{m.group(2).strip()}")
        _add("domain" if "." in m.group(1) else "host", m.group(1))
    for m in _REG_RE.finditer(s):
        _add("registry", m.group(1))
    for m in _TASK_RE.finditer(s):
        _add("task", m.group(1))
    for m in _SVC_RE.finditer(s):
        _add("service", m.group(1))
    for m in _SCRIPT_RE.finditer(s):
        _add("script", m.group(1))
    for m in _WIN_PATH_RE.finditer(s):
        _add("path", m.group(1))
    for m in _UNIX_PATH_RE.finditer(s):
        _add("path", m.group(1))
    for m in _HASH_RE.finditer(s):
        _add("hash", m.group(1))
    for m in _DOMAIN_RE.finditer(s):
        dom = m.group(1).lower()
        tld = dom.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_EXTS or _IP_RE.fullmatch(dom):
            continue
        _add("domain", dom)


def extract_observables(variant: dict) -> list:
    """Extract typed observables from a canonical Stage A command variant (masked + decoded)."""
    out, seen = [], set()
    if not isinstance(variant, dict):
        return out
    role = "attempt" if variant.get("linked") else "reference"
    _extract_from_text(variant.get("command_masked") or "", from_decoded=False, role=role, out=out, seen=seen)
    if variant.get("decoded_masked"):
        _extract_from_text(variant.get("decoded_masked") or "", from_decoded=True, role=role, out=out, seen=seen)

    def _add_struct(typ: str, val: str, r: str):
        nv = _norm_acct(val) if typ == "account" else str(val or "").strip().lower()
        if not nv or nv == "unknown":
            return
        key = (typ, nv, False)
        if key not in seen:
            seen.add(key)
            out.append({"type": typ, "value": nv, "from_decoded": False, "role": r})

    _add_struct("account", variant.get("caller") or "", "caller")
    _add_struct("account", variant.get("supplied_identity") or "", "supplied_identity")
    dest = str(variant.get("destination") or "").strip().lower()
    if dest:
        if _IP_RE.fullmatch(dest):
            _add_struct("ip", dest, "destination")
        elif "." in dest:
            _add_struct("domain", dest, "destination")
        else:
            _add_struct("host", dest, "destination")
    return out


def _group_instance_times(g: dict) -> list:
    """Collect concrete per-instance timestamps (launch_t or event_t) sorted ascending."""
    first, last = g.get("first_t"), g.get("last_t")
    return (first, last if last is not None else first) if first is not None else ()


def _obs_times(obs: dict) -> list:
    occs = obs.get("occurrences") or ()
    out = []
    for occ in occs:
        if isinstance(occ, (list, tuple)) and len(occ) >= 2 and occ[0] is not None:
            cnt = int(occ[2]) if len(occ) >= 3 and occ[2] is not None else 1
            out.append((float(occ[0]), float(occ[1]) if occ[1] is not None else float(occ[0]), max(1, cnt)))
    if not out and obs.get("t0") is not None:
        t0 = float(obs["t0"])
        t1 = float(obs["t1"]) if obs.get("t1") is not None else t0
        out.append((t0, t1, 1))
    return out


def _endpoints(obs, role):
    pair = obs.get(role)
    if isinstance(pair, (list, tuple)) and len(pair) >= 2:
        return pair[:2]
    return obs.get(role + "_typ"), obs.get(role + "_val")


def _temporal_records(ev_model):
    for obs in (ev_model or {}).get("observations") or ():
        if not obs.get("obs_id"):
            continue
        accounts = {_norm_acct(a) for a in obs.get("accounts") or ()}
        hosts = {_norm_host(h) for h in obs.get("hosts") or ()}
        keys = set()
        for role in ("subject", "target"):
            typ, val = _endpoints(obs, role)
            if typ in ("account", "user"):
                accounts.add(_norm_acct(val))
            elif typ in ("host", "domain"):
                hosts.add(_norm_host(val))
            elif typ and val:
                keys.add((typ, str(val)))
        accounts.discard("")
        hosts.discard("")
        keys.update(("account", a) for a in accounts)
        keys.update(("host", h) for h in hosts)
        keys.update(("domain", h) for h in hosts if "." in h)
        kind = obs.get("kind")
        # Only individual, typed authentication events can corroborate an account outcome.
        auth = kind in ("logon", "logon_success", "auth_fail", "kerberos") and len(accounts) == len(hosts) == 1
        subject, _ = _endpoints(obs, "subject")
        target, _ = _endpoints(obs, "target")
        auth = auth and subject in ("account", "user") and target == "host"
        outcome = obs.get("outcome") if auth else None
        relation = {OUTCOME_EFFECT: "observed_effect", OUTCOME_FAILED: "failure"}.get(outcome, "context_reference")
        yield keys, dict(ref_id=str(obs["obs_id"]), source=str(obs.get("source") or "temporal"),
                         title=str(kind or "observation"), relation_kind=relation, occurrences=_obs_times(obs),
                         hosts=hosts, accounts=accounts, session_id=obs.get("session_id"),
                         origin=_norm_host(obs.get("origin_host") or obs.get("source_host")))


def _contexts(out_eps, kerberos_analysis, http_analysis, windows_analysis, logon_rows):
    for ep in out_eps or ():
        keys = set()
        for h in ep.get("hosts") or ():
            keys.update((("host", h), ("domain", h)))
        for x in list(ep.get("drivers") or ()) + list(ep.get("ents") or ()):
            if isinstance(x, dict):
                typ = x.get("typ") or x.get("type")
                keys.add(("account" if typ == "user" else typ, str(x.get("value") or "")))
            elif isinstance(x, (list, tuple)) and len(x) >= 2:
                keys.add(("account" if x[0] == "user" else x[0], str(x[1])))
        for ev in ep.get("events") or ():
            fields = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            for k, typ in (("file_path", "path"), ("url", "url"), ("hash", "hash"), ("src_ip", "ip"),
                           ("service", "service"), ("task", "task"), ("registry", "registry"), ("share", "share")):
                if fields.get(k):
                    keys.add((typ, str(fields[k])))
            for k in ("command_line", "command", "script_block"):
                if fields.get(k):
                    keys.update((o["type"], o["value"]) for o in extract_observables({"command_masked": fields[k]}))
        yield keys, str(ep.get("id") or "episode"), ep.get("source") or "episode", ep.get("t"), ep.get("t1")
    wa = windows_analysis or {}
    for source, rows in (("logon summary", logon_rows), ("authentication summary", (kerberos_analysis or {}).get("kerb_failures")),
                         ("session", wa.get("logon_chains")), ("application policy", wa.get("applocker")),
                         ("HTTP", (http_analysis or {}).get("items"))):
        for i, row in enumerate(rows or ()):
            keys = [("account", row.get("account")), ("host", row.get("host")), ("domain", row.get("site")),
                    ("path", row.get("file_path")), ("url", row.get("url"))]
            keys.extend(("ip", ip) for ip in row.get("source_ips") or ())
            yield keys, str(row.get("id") or i), source, row.get("t0", row.get("t_logon")), row.get("t1")


def build_evidence_index(out_eps=None, *, ev_model=None, kerberos_analysis=None, http_analysis=None,
                         windows_analysis=None, assessment=None, model=None, logon_rows=None):
    by_key = defaultdict(list)
    key_ids = defaultdict(list)
    key_sets = defaultdict(set)
    key_seen_src = defaultdict(set)
    records = []
    auth_records = []
    rec_key_to_kid = {}
    exposures = {}

    def add(keys, rec):
        rec_id = len(records)
        rk = (rec["source"], rec["ref_id"])
        kid = rec_key_to_kid.get(rk)
        if kid is None:
            kid = len(rec_key_to_kid)
            rec_key_to_kid[rk] = kid
        rec["_rec_id"] = rec_id
        rec["_kid"] = kid
        records.append(rec)
        if rec["relation_kind"] != "context_reference":
            auth_records.append((rec_id, rec))
        for typ, val in keys:
            value = _norm_acct(val) if typ == "account" else str(val or "").strip().lower()
            if typ and value and value != "unknown":
                k = (typ, value)
                by_key[k].append(rec)
                if rk not in key_seen_src[k]:
                    key_seen_src[k].add(rk)
                    key_ids[k].append(rec_id)
                    key_sets[k].add(rec_id)

    for keys, rec in _temporal_records(ev_model):
        add(keys, rec)
    for keys, ref, source, start, end in _contexts(out_eps, kerberos_analysis, http_analysis, windows_analysis, logon_rows):
        add(keys, dict(ref_id=ref, source=source, title=source, relation_kind="context_reference",
                       occurrences=[(start, end if end is not None else start, 1)] if start is not None else []))
    by_ref = (assessment or {}).get("by_ref") or {}
    for c in (model or {}).get("creds") or ():
        acct = _norm_acct(c.get("account"))
        ref = str(c.get("n") or "")
        if not acct or c.get("t0") is None or str(c.get("verdict")).lower() not in _CLEAR_VERDICTS:
            continue
        if (by_ref.get(ref) or {}).get("tier") == "non_secret":
            continue
        if (c.get("cred_type") or _cr.cred_type(c.get("value", ""), c.get("fields"), c.get("verdict"))) != "Password":
            continue
        t = float(c["t0"])
        if acct not in exposures or t < exposures[acct]["t0"]:
            exposures[acct] = {"t0": t, "ref": ref or "K?"}
    return {
        "by_key": by_key,
        "key_ids": key_ids,
        "key_sets": key_sets,
        "records": records,
        "auth_records": auth_records,
        "exposures": exposures,
    }


def _attempt_index(db, groups):
    batch = []
    for g in groups:
        origin = _norm_host(g.get("host"))
        dest = _norm_host(g.get("destination"))
        hosts = {origin, dest} - {""}
        if not hosts:
            continue
        gid = g["group_id"]
        for v in g.get("variants") or ():
            acct = _norm_acct(v.get("supplied_identity"))
            if not acct or not v.get("linked"):
                continue
            for inst in v.get("instances") or ():
                t = inst.get("event_t")
                if t is None or "not confirmed" in str(inst.get("how")):
                    continue
                sid = _norm_session_id(inst.get("session_id"))
                iid = inst.get("instance_id")
                times = inst.get("attempt_times") or (t,)
                for host in hosts:
                    local = int(host != dest)
                    for at in times:
                        batch.append((acct, host, at, origin, sid, gid, iid, local))
                if len(batch) >= 4000:
                    db.executemany("INSERT INTO attempts VALUES (?,?,?,?,?,?,?,?)", batch)
                    batch.clear()
    if batch:
        db.executemany("INSERT INTO attempts VALUES (?,?,?,?,?,?,?,?)", batch)


def _unique_attempt(db, rec, acct, host, t, kind):
    # Logon IDs are host-local: never equate a target session with a caller session on another host.
    session = _norm_session_id(rec.get("session_id"))
    origin = rec.get("origin")
    found = None
    for src, sid, gid, iid in db.execute(
            "SELECT origin,session,gid,iid FROM attempts WHERE account=? AND host=? AND t BETWEEN ? AND ? AND local<=?",
            (acct, host, t - _INSTANCE_POST_S, t, int(kind == "failure"))):
        if origin and src != origin:
            continue
        if host == src and session and sid and _norm_logon_id(sid) != _norm_logon_id(session):
            continue
        if found is not None:
            return None
        found = gid, iid
    return found


def _precompute_unique_attempts(db, auth_records):
    """Run _unique_attempt ONCE per auth record occurrence (O(R_auth)) instead of per (group, record)."""
    matched_by_group = defaultdict(lambda: defaultdict(list))
    for rec_id, rec in auth_records:
        kind = rec["relation_kind"]
        host = next(iter(rec.get("hosts") or ()), "")
        acct = next(iter(rec.get("accounts") or ()), "")
        if not host or not acct:
            continue
        for t, end, count in rec["occurrences"]:
            if t != end or count != 1:
                continue
            match = _unique_attempt(db, rec, acct, host, t, kind)
            if match:
                matched_by_group[match[0]][rec_id].append((t, match[1]))
    return matched_by_group


def _temporal_rel(first, inst_times):
    if first is None or not inst_times:
        return "unknown"
    return "before" if first < inst_times[0] else "after" if first > inst_times[-1] else "during"


def _iter_resolved_matches(context_refs, context_index, observables, inst_times, non_ctx_by_key, *, only_context=False):
    seen = set()
    emitted = set()
    for o in observables:
        cids = (context_index.get(o["type"]) or {}).get(o["value"])
        if not cids:
            continue
        for cid in cids:
            rec = context_refs[cid]
            rk = (rec["source"], rec["ref_id"])
            if rk in seen:
                continue
            seen.add(rk)
            upgraded = non_ctx_by_key.get(rk)
            if upgraded is not None:
                if not only_context:
                    emitted.add(rk)
                    yield upgraded
            else:
                yield dict(
                    ref_id=rec["ref_id"],
                    source=rec["source"],
                    title=rec["title"],
                    matched_type=o["type"],
                    matched_value=o["value"],
                    from_decoded=o["from_decoded"],
                    relation_kind="context_reference",
                    temporal_relation=_temporal_rel(rec["t"], inst_times),
                )
    if not only_context:
        for rk, m in non_ctx_by_key.items():
            if rk not in emitted:
                yield m


class _LazyMatches:
    """O(1)-memory lazy view of a group's correlated matches backed by the shared context_refs pool."""

    __slots__ = ("_pool", "_cidx", "_obs", "_inst_times", "_non_ctx", "_non_ctx_list", "_total")

    def __init__(self, pool, cidx, obs, inst_times, non_ctx_by_key, total):
        self._pool = pool
        self._cidx = cidx
        self._obs = obs
        self._inst_times = inst_times
        self._non_ctx = non_ctx_by_key
        self._non_ctx_list = list(non_ctx_by_key.values())
        self._total = total

    def non_context_matches(self) -> list:
        return list(self._non_ctx_list)

    def _materialize(self) -> list:
        return list(_iter_resolved_matches(self._pool, self._cidx, self._obs, self._inst_times, self._non_ctx))

    def __len__(self) -> int:
        return self._total

    def __bool__(self) -> bool:
        return self._total > 0

    def __iter__(self):
        return _iter_resolved_matches(self._pool, self._cidx, self._obs, self._inst_times, self._non_ctx)

    def __getitem__(self, item):
        return self._materialize()[item]

    def __eq__(self, other):
        if isinstance(other, _LazyMatches):
            return self._materialize() == other._materialize()
        if isinstance(other, list):
            return self._materialize() == other
        return NotImplemented


class _LazyContextRefs:
    """O(1)-memory lazy view of a group's context_reference matches backed by the shared context_refs pool."""

    _is_lazy_context_refs = True
    __slots__ = ("_pool", "_cidx", "_obs", "_inst_times", "_non_ctx", "_count")

    def __init__(self, pool, cidx, obs, inst_times, non_ctx_by_key, count):
        self._pool = pool
        self._cidx = cidx
        self._obs = obs
        self._inst_times = inst_times
        self._non_ctx = non_ctx_by_key
        self._count = count

    def _materialize(self) -> list:
        return list(_iter_resolved_matches(
            self._pool, self._cidx, self._obs, self._inst_times, self._non_ctx, only_context=True,
        ))

    def __len__(self) -> int:
        return self._count

    def __bool__(self) -> bool:
        return self._count > 0

    def __iter__(self):
        return _iter_resolved_matches(
            self._pool, self._cidx, self._obs, self._inst_times, self._non_ctx, only_context=True,
        )

    def __getitem__(self, item):
        return self._materialize()[item]

    def __eq__(self, other):
        if isinstance(other, _LazyContextRefs):
            return self._materialize() == other._materialize()
        if isinstance(other, list):
            return self._materialize() == other
        return NotImplemented


def resolve_matches(command_evidence: dict, group: dict) -> list:
    """Reconstruct the full ordered matches list for a group from either live or compacted command_evidence."""
    corr = (group or {}).get("correlation") or {}
    raw_matches = corr.get("matches")
    if isinstance(raw_matches, _LazyMatches):
        return raw_matches._materialize()
    pool = (command_evidence or {}).get("context_refs")
    cidx = (command_evidence or {}).get("context_index")
    if not isinstance(pool, list) or not isinstance(cidx, dict):
        return list(raw_matches or ())
    non_ctx = {(m.get("source") or "", m.get("ref_id") or ""): m for m in (raw_matches or ()) if isinstance(m, dict)}
    return list(_iter_resolved_matches(
        pool, cidx, corr.get("observables") or (), _group_instance_times(group or {}), non_ctx,
    ))


def correlate_command_evidence(
    command_evidence: dict,
    *,
    out_eps=None,
    ev_model=None,
    kerberos_analysis=None,
    http_analysis=None,
    windows_analysis=None,
    assessment=None,
    model=None,
    logon_rows=None,
    process_context=None,
    proof_db=None,
) -> dict:
    """Correlate Stage A command groups against retained evidence with strict identity, role,
    and per-instance temporal guards. Never uses time-only attribution or aggregate proofs."""
    idx = build_evidence_index(
        out_eps=out_eps,
        ev_model=ev_model,
        kerberos_analysis=kerberos_analysis,
        http_analysis=http_analysis,
        windows_analysis=windows_analysis,
        assessment=assessment,
        model=model,
        logon_rows=logon_rows,
    )
    groups = (command_evidence or {}).get("groups") or ()
    if proof_db is not None:
        return _correlate_groups(groups, idx, process_context, proof_db, command_evidence=command_evidence)
    with proofs() as db:
        return _correlate_groups(groups, idx, process_context, db, command_evidence=command_evidence)


def _group_non_ctx_matches(g, obs_all, g_matched, records, key_sets):
    """Build individual dicts only for non-context_reference rows (observed_effect / failure)."""
    non_ctx_by_key = {}
    failures = set()
    failure_instances = set()
    if not (g_matched and g.get("linked")):
        return non_ctx_by_key, 0, [], []
    dest = _norm_host(g.get("destination") or "")
    origin = _norm_host(g.get("host") or "")
    hit_order = []
    for rec_id, hits in g_matched.items():
        rec = records[rec_id]
        kind = rec["relation_kind"]
        host = next(iter(rec.get("hosts") or ()), "")
        acct = next(iter(rec.get("accounts") or ()), "")
        if not (host and (host == dest or (kind == "failure" and host == origin))):
            continue
        first_o, first_idx = None, -1
        for oi, o in enumerate(obs_all):
            ks = key_sets.get((o["type"], o["value"]))
            if ks and rec_id in ks:
                first_o, first_idx = o, oi
                break
        if first_o is not None:
            hit_order.append((first_idx, rec_id, rec, first_o, hits, acct, host, kind))
    hit_order.sort(key=lambda x: (x[0], x[1]))
    for _oi, _rid, rec, o, hits, acct, host, kind in hit_order:
        rk = (rec["source"], rec["ref_id"])
        if rk in non_ctx_by_key:
            continue
        if kind == "failure":
            for t, iid in hits:
                failures.add((acct, host, t))
                if iid:
                    failure_instances.add(iid)
        non_ctx_by_key[rk] = dict(
            ref_id=rec["ref_id"], source=rec["source"], title=rec["title"],
            matched_type=o["type"], matched_value=o["value"], from_decoded=o["from_decoded"],
            relation_kind=kind, temporal_relation="at or after attempt",
        )
    return non_ctx_by_key, len(failures), sorted({t for _, _, t in failures}), sorted(failure_instances)


def _correlate_groups(groups, idx, process_context, db, command_evidence=None):
    _attempt_index(db, groups)
    matched_by_group = _precompute_unique_attempts(db, idx["auth_records"])
    records = idx["records"]
    key_ids = idx["key_ids"]
    key_sets = idx["key_sets"]
    by_group = {}
    proc_ctx = process_context if isinstance(process_context, dict) else {}

    # Shared O(R) pool of immutable context records and per-key posting lists (only keys hit by >=1 group).
    context_refs = []
    rec_id_to_cid = {}
    context_index = {}
    key_kid_sets = {}
    union_count_cache = {}

    def _ensure_key(typ, val):
        k = (typ, val)
        by_val = context_index.get(typ)
        if by_val is not None and val in by_val:
            return
        rids = key_ids.get(k)
        if not rids:
            return
        cids = []
        kids = set()
        for rid in rids:
            cid = rec_id_to_cid.get(rid)
            if cid is None:
                rec = records[rid]
                cid = len(context_refs)
                rec_id_to_cid[rid] = cid
                first = rec["occurrences"][0][0] if rec["occurrences"] else None
                context_refs.append({
                    "ref_id": rec["ref_id"],
                    "source": rec["source"],
                    "title": rec["title"],
                    "t": first,
                })
            cids.append(cid)
            kids.add(records[rid]["_kid"])
        context_index.setdefault(typ, {})[val] = cids
        key_kid_sets[k] = kids

    def _union_count(active_keys):
        if not active_keys:
            return 0
        cnt = union_count_cache.get(active_keys)
        if cnt is not None:
            return cnt
        if len(active_keys) == 1:
            cnt = len(key_kid_sets[next(iter(active_keys))])
        else:
            merged = set()
            for k in active_keys:
                merged.update(key_kid_sets[k])
            cnt = len(merged)
        union_count_cache[active_keys] = cnt
        return cnt

    for g in groups:
        g_id = g.get("group_id") or ""
        g_t0 = g.get("first_t")
        g_t1 = g.get("last_t") if g.get("last_t") is not None else g_t0
        inst_times = _group_instance_times(g)
        obs_all = []
        obs_seen = set()
        for v in (g.get("variants") or ()):
            for o in extract_observables(v):
                k = (o["type"], o["value"], o["from_decoded"])
                if k not in obs_seen:
                    obs_seen.add(k)
                    obs_all.append(o)

        active_keys_list = []
        for o in obs_all:
            k = (o["type"], o["value"])
            if k in key_sets:
                _ensure_key(o["type"], o["value"])
                active_keys_list.append(k)
        active_keys = frozenset(active_keys_list)
        total_unique = _union_count(active_keys)

        non_ctx_by_key, fail_count, failure_times, failure_inst_list = _group_non_ctx_matches(
            g, obs_all, matched_by_group.get(g_id), records, key_sets,
        )
        ctx_count = max(0, total_unique - len(non_ctx_by_key))
        observed_effects = [m for m in non_ctx_by_key.values() if m["relation_kind"] == "observed_effect"]

        # Proven clear password exposure before/after comparison
        accts = {_norm_acct(g.get("caller") or "")} | {_norm_acct(a) for a in (g.get("supplied_identities") or ())}
        accts.discard("")
        exp_hits = [idx["exposures"][a] for a in sorted(accts) if a in idx["exposures"]]
        exposure_relation = "none_known"
        earliest_exp = None
        if exp_hits:
            earliest_exp = min(e["t0"] for e in exp_hits)
            if g_t0 is None:
                exposure_relation = "exposed_time_unknown"
            elif g_t1 is not None and g_t1 < earliest_exp:
                exposure_relation = "before_exposure_only"
            elif g_t0 >= earliest_exp:
                exposure_relation = "after_exposure_only"
            else:
                exposure_relation = "spans_exposure"

        inst_n = int(g.get("process_instances") or 0)
        vol = int(g.get("attempts") or 0) if g.get("linked") else int(g.get("executions") or 0)
        attempts_per_launch = round(vol / inst_n, 2) if g.get("linked") and inst_n > 0 else None

        # Stage C integration point
        c_info = proc_ctx.get(g_id)
        if isinstance(c_info, dict):
            parent_ctx = c_info
        else:
            parent_ctx = {
                "status": "unknown",
                "parent_known": False,
                "descendants_known": False,
                "note": "No verified parent or descendant information.",
            }

        gc = {
            "group_id": g_id,
            "observables": obs_all,
            "matches": _LazyMatches(context_refs, context_index, obs_all, inst_times, non_ctx_by_key, total_unique),
            "observed_effects": observed_effects,
            "context_references": _LazyContextRefs(context_refs, context_index, obs_all, inst_times, non_ctx_by_key, ctx_count),
            "context_reference_count": ctx_count,
            "exposure_relation": exposure_relation,
            "earliest_exposure_t": earliest_exp,
            "exposure_refs": [e["ref"] for e in exp_hits],
            "correlated_failures": fail_count,
            "failure_times": failure_times,
            "failure_instances": failure_inst_list,
            "attempts_per_launch": attempts_per_launch,
            "parent_context": parent_ctx,
        }
        by_group[g_id] = gc
        g["correlation"] = gc

    if isinstance(command_evidence, dict):
        command_evidence["context_refs"] = context_refs
        command_evidence["context_index"] = context_index
    return {
        "version": 1,
        "by_group": by_group,
        "context_refs": context_refs,
        "context_index": context_index,
    }


def attach_process_context(command_evidence: dict, correlations: dict, process_context: dict) -> None:
    """Attach Stage C1 process_context onto existing B1 correlations without rebuilding the evidence index."""
    by_group = (correlations or {}).get("by_group") or {}
    pctx = process_context if isinstance(process_context, dict) else {}
    for g in (command_evidence or {}).get("groups") or ():
        g_id = str(g.get("group_id") or "")
        info = pctx.get(g_id)
        if not isinstance(info, dict):
            continue
        if g_id in by_group:
            by_group[g_id]["parent_context"] = info
        if isinstance(g.get("correlation"), dict):
            g["correlation"]["parent_context"] = info
