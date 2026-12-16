"""Typed observations: steps to observations, stable ids, occurrences, and an observation's accounts,
hosts and first time."""
from __future__ import annotations

import hashlib

from voyager.analyzers.incident.temporal.principals import PrincipalResolver
from voyager.analyzers.incident.temporal.vocab import (
    _HOST_COMPROMISE_RULES, _HOST_PROCESS_RULES, _LOGON_KINDS, _NEGATIVE_OUTCOMES, _PROCESS_CATS,
    _REACTIVATION_KINDS, OUTCOME_ATTEMPT_SENT, OUTCOME_EFFECT, OUTCOME_FAILED, OUTCOME_INFO,
    OUTCOME_TRANSPORT_SUCCESS, is_process_event, revocation_kind_from_fields, source_clock_skew_s,
)


def _seen_channel(where: str | None) -> str:
    w = str(where or "").strip()
    if w == "run as a process":
        return "ran"
    if w.startswith(("in ", "outside the URL")):
        return "sent"
    return "log"


def _pattern_span(pats: list[dict], fallback_t0, fallback_t1):
    ts = []
    occs = []
    for g in pats:
        for it in (g.get("items") or ()):
            if isinstance(it, (list, tuple)) and len(it) >= 3 and it[2] is not None:
                t_val = float(it[2])
                cnt = int(it[1]) if len(it) >= 2 and it[1] is not None else 1
                ts.append(t_val)
                occs.append((t_val, t_val, max(1, cnt)))
    if ts:
        return min(ts), max(ts), occs
    t0 = float(fallback_t0) if fallback_t0 is not None else None
    t1 = float(fallback_t1) if fallback_t1 is not None else t0
    if t0 is not None:
        occs.append((t0, t1 if t1 is not None else t0, 1))
    return t0, t1, occs


def _time_kind(f: dict, t0, t1) -> str:
    """The finding's own `time_kind` (a module finding's) where its own times support it, else the derived kind
    (point if t0 else unknown): unknown always; point with t0; valid_interval with t1 > t0 (an explicit bound);
    recurring never (a step carries no per-occurrence times of its own)."""
    own = f.get("time_kind")
    if own == "unknown" or (own == "valid_interval" and t0 is not None and t1 is not None and t1 > t0):
        return own
    return "point" if t0 is not None else "unknown"


def observations_from_step(step: dict) -> list[dict]:
    """Convert an incident step into one or more typed observations.
    A step carrying mixed `sent` (request-injected) and `ran` (run as a process) evidence yields
    separate observations so `ran` can verify/enable while `sent` never does."""
    if not isinstance(step, dict):
        return []
    f = step.get("f") or {}
    base_id = str(f.get("id") or step.get("n") or "step")
    rule = str(f.get("rule") or "").strip().lower()
    src = str(f.get("source") or "")
    t0 = f.get("t0")
    t1 = f.get("t1") if f.get("t1") is not None else t0
    hosts = list(step.get("hosts") or f.get("hosts") or ())
    accounts = list(f.get("accounts") or ())
    ips = list(f.get("addresses") or f.get("source_ips") or ())
    ents = step.get("ents")
    items = ents.keys() if isinstance(ents, dict) else (ents or ())
    for it in items:
        if isinstance(it, (list, tuple)) and len(it) >= 2:
            tl = str(it[0]).lower()
            if tl in ("account", "user") and str(it[1]) not in accounts:
                accounts.append(str(it[1]))
            elif tl == "ip" and str(it[1]) not in ips:
                ips.append(str(it[1]))
            elif tl in ("host", "domain", "site") and str(it[1]) not in hosts:
                hosts.append(str(it[1]))
    subj_typ = "account" if accounts else ("ip" if ips else ("host" if hosts else ""))
    subj_val = accounts[0] if accounts else (ips[0] if ips else (hosts[0] if hosts else ""))
    tgt_typ = "host" if hosts else ("account" if accounts else "")
    tgt_val = hosts[0] if hosts else (accounts[0] if accounts else "")
    sess = str(f.get("session_id") or f.get("logon_id") or f.get("subject_logon_id") or "")
    skew = float(f["clock_skew_s"]) if f.get("clock_skew_s") is not None else source_clock_skew_s(src)

    pats = list(step.get("patterns") or ())
    if pats:
        by_ch: dict[str, list[dict]] = {}
        for g in pats:
            ch = _seen_channel(g.get("where"))
            by_ch.setdefault(ch, []).append(g)
        out = []
        for ch in ("ran", "sent", "log"):
            grp = by_ch.get(ch)
            if not grp:
                continue
            pt0, pt1, occs = _pattern_span(grp, t0, t1)
            outcome = OUTCOME_EFFECT if ch == "ran" else (OUTCOME_ATTEMPT_SENT if ch == "sent" else OUTCOME_INFO)
            out.append({
                "obs_id": f"{base_id}:{ch}" if len(by_ch) > 1 else base_id,
                "kind": "execution" if ch == "ran" else ("attempt" if ch == "sent" else "log"),
                "seen": ch,
                "subject_typ": subj_typ,
                "subject_val": subj_val,
                "target_typ": tgt_typ,
                "target_val": tgt_val,
                "source": src,
                "time_kind": _time_kind(f, pt0, pt1),
                "t0": pt0,
                "t1": pt1,
                "occurrences": occs,
                "clock_skew_s": skew,
                "session_id": sess,
                "outcome": outcome,
                "summary": str(f.get("title") or rule or "step"),
                "step": step,
            })
        return out

    raw_out = str(f.get("outcome") or "").strip().lower()
    cat = str(f.get("cat") or "").strip().lower()
    prov = f.get("provider") or f.get("family") or ""
    eid = f.get("event_id")
    if not prov and src:
        low_s = src.lower()
        if "sysmon" in low_s:
            prov = "sysmon"
        elif "powershell" in low_s:
            prov = "powershell"
        elif "win · sec" in low_s or "xmlwineventlog:security" in low_s:
            prov = "windows_security"
        elif "win · sys" in low_s or "xmlwineventlog:system" in low_s:
            prov = "windows_system"

    rev_k = revocation_kind_from_fields(prov, f)
    seen = ""
    obs_kind = str(step.get("phase") or cat or "observation")
    if rev_k in _REACTIVATION_KINDS:
        outcome = OUTCOME_EFFECT
        obs_kind = "reactivation"
    elif rev_k and not (int(f.get("ok") or 0) > 0):
        outcome = OUTCOME_EFFECT
        obs_kind = "revocation"
    elif raw_out in _NEGATIVE_OUTCOMES:
        outcome = OUTCOME_FAILED
    elif str(f.get("seen") or "").strip().lower() == "ran":
        outcome = OUTCOME_EFFECT
        seen = "ran"
        obs_kind = "execution"
    elif is_process_event(prov, eid) or cat in _PROCESS_CATS or rule in _HOST_PROCESS_RULES:
        outcome = OUTCOME_EFFECT
        seen = "ran"
        obs_kind = "execution"
    elif (cat == "logon" or step.get("phase") == "valid") and (
        int(f.get("ok") or 0) > 0 or bool(f.get("after_lock")) or raw_out == "success"
    ):
        outcome = OUTCOME_EFFECT
        obs_kind = "compromise_logon" if bool(f.get("after_lock")) else "logon"
    elif raw_out in ("success", OUTCOME_EFFECT):
        outcome = OUTCOME_EFFECT
    else:
        st_code = 0
        try:
            st_code = int(f.get("status") or 0)
        except (TypeError, ValueError):
            st_code = 0
        if 200 <= st_code < 300:
            outcome = OUTCOME_TRANSPORT_SUCCESS
        elif rule in _HOST_COMPROMISE_RULES and str(f.get("sev") or "").lower() == "high":
            outcome = OUTCOME_EFFECT
            if rule in ("web.sqli", "web.injection", "web.shell", "net.access"):
                obs_kind = "exploit"
            elif rule in ("kerb.hash_dump", "ps.creds"):
                obs_kind = "cred_access"
            elif rule in ("leak.secret", "leak.key", "leak.kerb_hash", "net.creds"):
                obs_kind = "cred_exposed"
        else:
            outcome = OUTCOME_INFO

    ft0 = float(t0) if t0 is not None else None
    ft1 = float(t1) if t1 is not None else ft0
    return [{
        "obs_id": base_id,
        "kind": obs_kind,
        "seen": seen,
        "revocation_kind": rev_k,
        "subject_typ": subj_typ,
        "subject_val": subj_val,
        "target_typ": tgt_typ,
        "target_val": tgt_val,
        "source": src,
        "time_kind": _time_kind(f, ft0, ft1),
        "t0": ft0,
        "t1": ft1,
        "occurrences": [(ft0, ft1, 1)] if ft0 is not None else [],
        "clock_skew_s": skew,
        "session_id": sess,
        "outcome": outcome,
        "summary": str(f.get("title") or rule or "step"),
        "step": step,
    }]


def _stable_obs_id(prefix: str, *parts) -> str:
    """Deterministic, order-independent observation ID derived strictly from scoped content & proof lineage
    (never from enumerate ordinals, so inserting/reordering unrelated observations never shifts IDs)."""
    raw = "|".join(str(p or "").strip().lower() for p in parts)
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def compact_occurrences(timestamps, bucket_s: float = 60.0) -> list[tuple[float, float, int]]:
    """Compact raw timestamps into sorted fixed-boundary (non-chaining) `(t_start, t_end, count)` buckets.
    Never chains adjacent windows: events every 59s over an hour stay as discrete <60s buckets,
    never collapsing into one continuous hour-long span."""
    pts = []
    for item in (timestamps or ()):
        if isinstance(item, (list, tuple)):
            if len(item) >= 3 and item[0] is not None:
                t0 = float(item[0])
                t1 = float(item[1]) if item[1] is not None else t0
                cnt = max(1, int(item[2]))
                pts.append((t0, max(t0, t1), cnt))
            elif len(item) >= 1 and item[0] is not None:
                t0 = float(item[0])
                pts.append((t0, t0, 1))
        elif item is not None:
            t0 = float(item)
            pts.append((t0, t0, 1))
    if not pts:
        return []
    if bucket_s <= 0:
        by_exact: dict[float, int] = {}
        for t0, _t1, n in pts:
            by_exact[t0] = by_exact.get(t0, 0) + n
        return [(t, t, cnt) for t, cnt in sorted(by_exact.items())]
    buckets: dict[int, list] = {}
    for t0, t1, n in pts:
        bid = int(t0 // bucket_s)
        cur = buckets.get(bid)
        if cur is None:
            buckets[bid] = [t0, t1, n]
        else:
            if t0 < cur[0]:
                cur[0] = t0
            if t1 > cur[1]:
                cur[1] = t1
            cur[2] += n
    return [(b[0], b[1], b[2]) for b in sorted(buckets.values(), key=lambda x: (x[0], x[1]))]


def _canon_ent_str(val: str, alias_map: dict[tuple[str, str], str]) -> str:
    raw = str(val or "").strip()
    if not raw:
        return ""
    if ":" in raw:
        typ, rest = raw.split(":", 1)
        t_low = typ.strip().lower()
        v_low = rest.strip().lower()
        v_low = alias_map.get((t_low, v_low), v_low)
        return f"{t_low}:{v_low}"
    return raw.lower()


def _canon_val(typ: str | None, val: str | None, alias_map: dict[tuple[str, str], str]) -> str:
    t_low = str(typ or "").strip().lower()
    v_low = str(val or "").strip().lower()
    if not v_low:
        return ""
    return alias_map.get((t_low, v_low), v_low)


def _obs_host_context(obs: dict) -> str:
    h = str(obs.get("host") or "").strip()
    if h:
        return h
    if str(obs.get("target_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = str(obs.get("target_val") or "").strip()
        if v:
            return v
    if str(obs.get("subject_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = str(obs.get("subject_val") or "").strip()
        if v:
            return v
    return ""


def _obs_accounts(
    obs: dict,
    alias_map: dict[tuple[str, str], str],
    resolver: PrincipalResolver | None = None,
) -> set[str]:
    out = set()
    host_ctx = _obs_host_context(obs)
    dom_ctx = str(obs.get("domain") or "").strip()
    is_loc = bool(obs.get("is_local_sam"))
    if str(obs.get("subject_typ") or "").strip().lower() in ("account", "user"):
        raw_v = obs.get("subject_val")
        sid_v = str(obs.get("subject_sid") or obs.get("sid") or "").strip()
        v = (
            resolver.resolve(raw_v, domain=dom_ctx, host=host_ctx, sid=sid_v, is_local_sam=is_loc)
            if resolver is not None else _canon_val("account", raw_v, alias_map)
        )
        if v:
            out.add(v)
    if str(obs.get("target_typ") or "").strip().lower() in ("account", "user"):
        raw_v = obs.get("target_val")
        sid_v = str(obs.get("target_sid") or obs.get("sid") or "").strip()
        v = (
            resolver.resolve(raw_v, domain=dom_ctx, host=host_ctx, sid=sid_v, is_local_sam=is_loc)
            if resolver is not None else _canon_val("account", raw_v, alias_map)
        )
        if v:
            out.add(v)
    return out


def _obs_hosts(obs: dict, alias_map: dict[tuple[str, str], str]) -> set[str]:
    out = set()
    if str(obs.get("subject_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = _canon_val("host", obs.get("subject_val"), alias_map)
        if v:
            out.add(v)
    if str(obs.get("target_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = _canon_val("host", obs.get("target_val"), alias_map)
        if v:
            out.add(v)
    return out


def _obs_occurrences_with_proof(obs: dict) -> list[tuple[float, float, int, str]]:
    occs = obs.get("occurrences")
    if occs:
        out = []
        for it in occs:
            if isinstance(it, (list, tuple)) and len(it) >= 2 and it[0] is not None:
                t0 = float(it[0])
                t1 = float(it[1]) if it[1] is not None else t0
                cnt = int(it[2]) if len(it) >= 3 and it[2] is not None else 1
                pref = str(it[3]) if len(it) >= 4 and it[3] is not None else ""
                out.append((t0, max(t0, t1), max(1, cnt), pref))
            elif isinstance(it, (int, float)):
                out.append((float(it), float(it), 1, ""))
        if out:
            out.sort(key=lambda x: (x[0], x[1]))
            return out
    t0 = obs.get("t0")
    if t0 is None:
        return []
    ft0 = float(t0)
    ft1 = float(obs["t1"]) if obs.get("t1") is not None else ft0
    prefs = obs.get("proof_refs") or ()
    p0 = str(prefs[0]) if prefs else ""
    return [(ft0, max(ft0, ft1), 1, p0)]


def _obs_occurrences(obs: dict) -> list[tuple[float, float, int]]:
    return [(t0, t1, cnt) for t0, t1, cnt, _ in _obs_occurrences_with_proof(obs)]


def _is_successful_logon_obs(obs: dict) -> bool:
    k = str(obs.get("kind") or "").strip().lower()
    o = str(obs.get("outcome") or "").strip().lower()
    return k in _LOGON_KINDS and o in (OUTCOME_EFFECT, "success")


def _first_obs_t(o: dict) -> float | None:
    """Earliest known occurrence timestamp for `o`, or None when time is unknown."""
    if str(o.get("time_kind") or "point").lower() == "unknown":
        return None
    occs = _obs_occurrences(o)
    if not occs:
        return None
    return float(occs[0][0])


def _norm_session_id(val) -> str:
    s = str(val or "").strip()
    if not s or s.lower() in ("-", "0x0", "0x00000000", "(null)", "none"):
        return ""
    return s
