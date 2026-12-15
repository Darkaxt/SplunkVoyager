"""Temporal Evidence Model (Stage C): additive evidence store and dual-projection causal analysis.

Separates:
  - Canvas projection (permissive exploration): retains all observations and context/mention/change links
    so analysts can explore the graph freely.
  - Inference projection (constrained directed causal reasoning): traverses ONLY directed `enables` and
    scoped `precedes` edges (never `context`, `mention`, `change`, `same_entity`, or reverse edges),
    respecting:
      * time kinds: `point`, `recurring` (per-occurrence times, never collapsed [min, max]),
        `valid_interval` (bounded validity with TTL / revocation), and `unknown` (never orders causally);
      * source clock uncertainty (`clock_skew_s`): overlapping intervals yield "order unclear (clocks overlap)";
      * shared-infrastructure and session boundaries (no transitive leakage through shared hosts/proxies);
      * alias resolution (`ev_alias`);
      * provider/family-scoped event IDs (never ambiguous bare IDs such as "1");
      * distinct transport-success vs. observed-application-effect outcomes;
      * mixed sent/ran step splitting (separate observations per evidence channel);
      * exact earliest-arrival search with no hop, frontier, or score cutoffs (and plain-words reporting
        "chain search was not finished" if explicitly interrupted).

Persistence:
  - Additive SQLite tables (`ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, `ev_hypothesis`) inside
    `entities/mapper.db`.
  - DDL and writes happen ONLY via `persist_evidence()` during analysis/re-analysis; `read_evidence_ro()`
    uses SQLite read-only mode (`?mode=ro`) and NEVER executes DDL or writes.
"""
from __future__ import annotations

import heapq
import json
import sqlite3
from pathlib import Path

EV_TABLES = ("ev_obs", "ev_obs_occ", "ev_alias", "ev_link", "ev_hypothesis")

EV_SCHEMA = """
CREATE TABLE IF NOT EXISTS ev_obs (
    obs_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    subject_typ TEXT,
    subject_val TEXT,
    target_typ TEXT,
    target_val TEXT,
    source TEXT,
    time_kind TEXT NOT NULL,
    t0 REAL,
    t1 REAL,
    clock_skew_s REAL NOT NULL DEFAULT 0.0,
    session_id TEXT,
    outcome TEXT NOT NULL DEFAULT 'info',
    summary TEXT,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_obs_occ (
    obs_id TEXT NOT NULL,
    t REAL NOT NULL,
    end_t REAL,
    count INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (obs_id, t, source, session_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ev_alias (
    canonical_typ TEXT NOT NULL,
    canonical_val TEXT NOT NULL,
    alias_typ TEXT NOT NULL,
    alias_val TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (canonical_typ, canonical_val, alias_typ, alias_val, scope)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ev_link (
    link_id TEXT PRIMARY KEY,
    from_obs TEXT NOT NULL,
    to_obs TEXT NOT NULL,
    edge_kind TEXT NOT NULL,
    reason TEXT,
    shared_entity TEXT,
    t0 REAL,
    t1 REAL,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_hypothesis (
    hyp_id TEXT PRIMARY KEY,
    anchor_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    status_text TEXT NOT NULL,
    hop_count INTEGER NOT NULL DEFAULT 0,
    hops_json TEXT,
    blocked_reason TEXT,
    incomplete INTEGER NOT NULL DEFAULT 0
);
"""

OUTCOME_EFFECT = "effect"
OUTCOME_TRANSPORT_SUCCESS = "transport_success"
OUTCOME_ATTEMPT_SENT = "attempt_sent"
OUTCOME_FAILED = "failed"
OUTCOME_INFO = "info"
OUTCOME_UNKNOWN = "unknown"

INFERENCE_EDGE_KINDS = frozenset({"enables", "precedes"})
NON_CAUSAL_EDGE_KINDS = frozenset({"context", "mention", "change", "same_entity"})
NON_ENABLING_OUTCOMES = frozenset({OUTCOME_TRANSPORT_SUCCESS, OUTCOME_ATTEMPT_SENT, OUTCOME_FAILED})

STATUS_TEXT = {
    "anchor": "starting point",
    "confirmed": "shown by the logs",
    "plausible": "possible",
    "ambiguous": "order unclear (clocks overlap)",
    "impossible_before": "not possible: happened before",
    "impossible_revoked": "credential was reset/expired before use",
    "unlinked": "not linked",
    "independent": "independent activity",
    "search_incomplete": "chain search was not finished",
}

# Scoped (provider_family, event_id) pairs that record genuine host process/audit creation effects.
# Bare event IDs (especially "1") are NEVER accepted without a matching provider/family.
_SCOPED_PROCESS_EVENT_IDS = frozenset({
    ("sysmon", "1"),
    ("windows_security", "4688"),
    ("windows_security", "4697"),
    ("windows_security", "4698"),
    ("windows_security", "4720"),
    ("windows_security", "4728"),
    ("windows_system", "7045"),
    ("powershell", "4104"),
})

_HOST_PROCESS_RULES = frozenset({
    "unix.sudo", "unix.revshell", "unix.tmpexec",
    "ps.encoded", "ps.cradle", "ps.evasion", "ps.lateral", "ps.persistence",
    "win.webshell", "win.task", "win.service", "win.account", "win.group",
})
_PROCESS_CATS = frozenset({"process", "proc_create", "process_creation", "auditd_execve"})
_NEGATIVE_OUTCOMES = frozenset({"fail", "failure", "failed", "denied", "blocked", "error", "locked"})


def _normalize_provider_family(provider_or_family: str | None) -> str:
    raw = str(provider_or_family or "").strip().lower()
    if not raw:
        return ""
    if "sysmon" in raw:
        return "sysmon"
    if "powershell" in raw or raw in ("ps", "win_ps"):
        return "powershell"
    if any(tok in raw for tok in ("security-auditing", "windows_security", "win_sec", "win · sec", "wineventlog:security")):
        return "windows_security"
    if any(tok in raw for tok in ("windows_system", "service control manager", "wineventlog:system", "win_sys")):
        return "windows_system"
    if raw in ("win", "windows", "xmlwineventlog"):
        return "windows_security"
    return raw


def is_process_event(provider_or_family: str | None, event_id: str | int | None) -> bool:
    """Return True iff `(provider_or_family, event_id)` is a known host process/audit creation event.
    Bare event IDs (like '1') with missing or unrelated providers always return False."""
    eid = str(event_id or "").strip()
    if not eid:
        return False
    fam = _normalize_provider_family(provider_or_family)
    if not fam:
        return False
    if (fam, eid) in _SCOPED_PROCESS_EVENT_IDS:
        return True
    if fam == "windows_security" and ("windows_system", eid) in _SCOPED_PROCESS_EVENT_IDS:
        return True
    return False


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
    if not accounts:
        ents = step.get("ents")
        items = ents.keys() if isinstance(ents, dict) else (ents or ())
        for it in items:
            if isinstance(it, (list, tuple)) and len(it) >= 2 and str(it[0]).lower() in ("account", "user"):
                accounts.append(str(it[1]))
    subj_typ = "account" if accounts else ("host" if hosts else "")
    subj_val = accounts[0] if accounts else (hosts[0] if hosts else "")
    tgt_typ = "host" if hosts else ""
    tgt_val = hosts[0] if hosts else ""
    sess = str(f.get("session_id") or f.get("logon_id") or f.get("subject_logon_id") or "")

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
                "time_kind": "point" if pt0 is not None else "unknown",
                "t0": pt0,
                "t1": pt1,
                "occurrences": occs,
                "clock_skew_s": float(f.get("clock_skew_s") or 0.0),
                "session_id": sess,
                "outcome": outcome,
                "summary": str(f.get("title") or rule or "step"),
                "step": step,
            })
        return out

    # No pattern groups: classify using scoped provider/event_id, host process rules, logon ok, or explicit outcome.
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

    seen = ""
    if raw_out in _NEGATIVE_OUTCOMES:
        outcome = OUTCOME_FAILED
    elif str(f.get("seen") or "").strip().lower() == "ran":
        outcome = OUTCOME_EFFECT
        seen = "ran"
    elif is_process_event(prov, eid) or cat in _PROCESS_CATS or rule in _HOST_PROCESS_RULES:
        outcome = OUTCOME_EFFECT
        seen = "ran"
    elif (cat == "logon" or step.get("phase") == "valid") and (
        int(f.get("ok") or 0) > 0 or bool(f.get("after_lock")) or raw_out == "success"
    ):
        outcome = OUTCOME_EFFECT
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
        else:
            outcome = OUTCOME_INFO

    ft0 = float(t0) if t0 is not None else None
    ft1 = float(t1) if t1 is not None else ft0
    return [{
        "obs_id": base_id,
        "kind": str(step.get("phase") or cat or "observation"),
        "seen": seen,
        "subject_typ": subj_typ,
        "subject_val": subj_val,
        "target_typ": tgt_typ,
        "target_val": tgt_val,
        "source": src,
        "time_kind": "point" if ft0 is not None else "unknown",
        "t0": ft0,
        "t1": ft1,
        "occurrences": [(ft0, ft1, 1)] if ft0 is not None else [],
        "clock_skew_s": float(f.get("clock_skew_s") or 0.0),
        "session_id": sess,
        "outcome": outcome,
        "summary": str(f.get("title") or rule or "step"),
        "step": step,
    }]


def compact_occurrences(timestamps, bucket_s: float = 60.0) -> list[tuple[float, float, int]]:
    """Compact raw timestamps into sorted (t_start, t_end, count) occurrence spans within `bucket_s`
    so recurring observations stay compact at 1.6M events without collapsing across real time gaps."""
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
    pts.sort(key=lambda x: (x[0], x[1]))
    out: list[tuple[float, float, int]] = []
    cur_t0, cur_t1, cur_n = pts[0]
    for t0, t1, n in pts[1:]:
        if bucket_s > 0 and t0 <= cur_t1 + bucket_s:
            if t1 > cur_t1:
                cur_t1 = t1
            cur_n += n
        else:
            out.append((cur_t0, cur_t1, cur_n))
            cur_t0, cur_t1, cur_n = t0, t1, n
    out.append((cur_t0, cur_t1, cur_n))
    return out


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


def _obs_accounts(obs: dict, alias_map: dict[tuple[str, str], str]) -> set[str]:
    out = set()
    if str(obs.get("subject_typ") or "").strip().lower() in ("account", "user"):
        v = _canon_val("account", obs.get("subject_val"), alias_map)
        if v:
            out.add(v)
    if str(obs.get("target_typ") or "").strip().lower() in ("account", "user"):
        v = _canon_val("account", obs.get("target_val"), alias_map)
        if v:
            out.add(v)
    return out


def _obs_occurrences(obs: dict) -> list[tuple[float, float, int]]:
    occs = obs.get("occurrences")
    if occs:
        out = []
        for it in occs:
            if isinstance(it, (list, tuple)) and len(it) >= 2 and it[0] is not None:
                t0 = float(it[0])
                t1 = float(it[1]) if it[1] is not None else t0
                cnt = int(it[2]) if len(it) >= 3 and it[2] is not None else 1
                out.append((t0, max(t0, t1), max(1, cnt)))
            elif isinstance(it, (int, float)):
                out.append((float(it), float(it), 1))
        if out:
            out.sort(key=lambda x: (x[0], x[1]))
            return out
    t0 = obs.get("t0")
    if t0 is None:
        return []
    ft0 = float(t0)
    ft1 = float(obs["t1"]) if obs.get("t1") is not None else ft0
    return [(ft0, max(ft0, ft1), 1)]


def _eval_hop_time(u: dict, u_arr: float, v: dict) -> tuple[str, float | None]:
    """Evaluate forward temporal validity of moving from `u` (arrived at `u_arr`) to `v`.
    Returns `(state, next_arr)` where state is one of:
      - 'ok': valid forward transition with earliest valid arrival time `next_arr`
      - 'ambiguous': unknown timestamp or cross-source clock uncertainty overlap
      - 'revoked': `u` is a valid_interval that expired or was reset/revoked before `v`
      - 'before': `v` strictly ended before `u_arr`
    """
    u_skew = max(0.0, float(u.get("clock_skew_s") or 0.0))
    v_skew = max(0.0, float(v.get("clock_skew_s") or 0.0))
    comb_skew = u_skew + v_skew

    v_kind = str(v.get("time_kind") or "point").strip().lower()
    if v_kind == "unknown" or (v.get("t0") is None and not v.get("occurrences")):
        return "ambiguous", None

    # Validity / revocation window on source observation `u`
    u_valid_end = None
    if str(u.get("time_kind") or "").strip().lower() == "valid_interval":
        ends = [float(x) for x in (u.get("t1"), u.get("revoked_at")) if x is not None]
        if ends:
            u_valid_end = min(ends)
    elif u.get("revoked_at") is not None:
        u_valid_end = float(u["revoked_at"])

    if v_kind == "recurring":
        occs = _obs_occurrences(v)
        if not occs:
            return "ambiguous", None
        saw_ambig = False
        saw_revoked = False
        for o0, o1, _ in occs:
            if u_valid_end is not None and (o0 - v_skew) > (u_valid_end + u_skew):
                saw_revoked = True
                continue
            if o1 < u_arr - comb_skew:
                continue
            if comb_skew > 0 and o0 < u_arr and o1 >= u_arr - comb_skew:
                saw_ambig = True
                continue
            return "ok", max(u_arr, o0)
        if saw_ambig:
            return "ambiguous", None
        if saw_revoked:
            return "revoked", None
        return "before", None

    # point or valid_interval
    v0 = float(v["t0"])
    v1 = float(v["t1"]) if v.get("t1") is not None else v0
    if v1 < v0:
        v1 = v0

    if u_valid_end is not None and (v0 - v_skew) > (u_valid_end + u_skew):
        return "revoked", None

    if comb_skew > 0 and v0 < u_arr and v1 >= u_arr - comb_skew:
        return "ambiguous", None

    if v1 < u_arr - comb_skew:
        return "before", None

    # Valid forward transition
    return "ok", max(u_arr, v0)


def build_temporal_model(
    anchor_id: str,
    observations: list[dict],
    links: list[dict] | None = None,
    aliases: list[tuple] | None = None,
    *,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    max_expansions: int | None = None,
) -> dict:
    """Build dual-projection temporal evidence model (canvas + directed causal inference)."""
    alias_rows: list[tuple[str, str, str, str, str]] = []
    alias_map: dict[tuple[str, str], str] = {}
    for row in (aliases or ()):
        if len(row) >= 4:
            ct, cv = str(row[0]).strip().lower(), str(row[1]).strip().lower()
            at, av = str(row[2]).strip().lower(), str(row[3]).strip().lower()
            sc = str(row[4]).strip() if len(row) >= 5 else ""
            if ct and cv and at and av:
                alias_rows.append((ct, cv, at, av, sc))
                alias_map[(at, av)] = cv

    shared_set = {_canon_ent_str(x, alias_map) for x in (shared_infra or ()) if x}

    obs_by_id: dict[str, dict] = {}
    for raw_o in (observations or ()):
        oid = str(raw_o.get("obs_id") or "").strip()
        if not oid:
            continue
        obs_by_id[oid] = dict(raw_o, obs_id=oid)

    all_links = [dict(lk) for lk in (links or ()) if lk.get("from_obs") and lk.get("to_obs")]

    # Build gated directed inference adjacency (ONLY enables & scoped precedes; NEVER context/mention/change/reverse)
    gated_adj: dict[str, list[dict]] = {oid: [] for oid in obs_by_id}
    for lk in all_links:
        ek = str(lk.get("edge_kind") or "").strip().lower()
        if ek not in INFERENCE_EDGE_KINDS:
            continue
        u_id = str(lk["from_obs"])
        v_id = str(lk["to_obs"])
        u = obs_by_id.get(u_id)
        v = obs_by_id.get(v_id)
        if u is None or v is None or u_id == v_id:
            continue

        # Auditor C(2): transport-only success (e.g. HTTP 2xx) or sent attempt or failed step NEVER enables
        u_out = str(u.get("outcome") or OUTCOME_INFO).strip().lower()
        if ek == "enables" and u_out in NON_ENABLING_OUTCOMES:
            continue

        u_accts = _obs_accounts(u, alias_map)
        v_accts = _obs_accounts(v, alias_map)
        same_acct = bool(u_accts & v_accts)
        u_sess = str(u.get("session_id") or "").strip().lower()
        v_sess = str(v.get("session_id") or "").strip().lower()
        same_sess = bool(u_sess and v_sess and u_sess == v_sess)
        diff_sess = bool(u_sess and v_sess and u_sess != v_sess)

        sh = _canon_ent_str(lk.get("shared_entity") or "", alias_map)
        if sh and sh in shared_set and not (same_acct or same_sess):
            continue
        if diff_sess and not (ek == "enables" and same_acct):
            continue

        gated_adj[u_id].append(lk)

    anchor = obs_by_id.get(str(anchor_id))
    hypotheses: dict[str, dict] = {}
    search_incomplete = False
    incomplete_reason = ""

    if anchor is None:
        return {
            "anchor_id": str(anchor_id),
            "observations": list(obs_by_id.values()),
            "aliases": alias_rows,
            "links": all_links,
            "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
            "inference": {
                "anchor_id": str(anchor_id),
                "hypotheses": {},
                "paths": [],
                "search_incomplete": False,
                "incomplete_reason": "",
            },
        }

    # Timeless reachability on gated causal graph so we can distinguish "happened before" from "not linked"
    gated_reach: set[str] = {anchor["obs_id"]}
    q_r = [anchor["obs_id"]]
    while q_r:
        cur = q_r.pop(0)
        for lk in gated_adj.get(cur, ()):
            nxt = str(lk["to_obs"])
            if nxt not in gated_reach:
                gated_reach.add(nxt)
                q_r.append(nxt)

    # Exact earliest-arrival Dijkstra on gated directed graph (NO hop cap, NO frontier[:12], NO score floor)
    anc_id = anchor["obs_id"]
    anc_occs = _obs_occurrences(anchor)
    anc_unknown = str(anchor.get("time_kind") or "point").lower() == "unknown" or not anc_occs

    best_state: dict[str, tuple[float, int, int, list[dict]]] = {}
    # state value: (earliest_t, all_enables_rank [0=confirmed, 1=plausible], hop_count, path_hops)
    ambiguous_nodes: dict[str, str] = {}
    revoked_nodes: dict[str, str] = {}
    before_nodes: dict[str, str] = {}

    if not anc_unknown:
        anc_t0 = anc_occs[0][0]
        best_state[anc_id] = (anc_t0, 0, 0, [])
        # heap item: (arrival_t, rank, hops, obs_id, path)
        pq: list[tuple[float, int, int, str, list[dict]]] = [(anc_t0, 0, 0, anc_id, [])]
        expansions = 0
        while pq:
            arr_t, rank, hops, u_id, path = heapq.heappop(pq)
            cur_best = best_state.get(u_id)
            if cur_best is not None and (arr_t, rank, hops) > (cur_best[0], cur_best[1], cur_best[2]):
                continue
            if max_expansions is not None and expansions >= int(max_expansions):
                search_incomplete = True
                incomplete_reason = STATUS_TEXT["search_incomplete"]
                break
            expansions += 1
            u = obs_by_id[u_id]
            in_path = {anc_id} | {h["to_obs"] for h in path}
            for lk in gated_adj.get(u_id, ()):
                v_id = str(lk["to_obs"])
                if v_id in in_path:
                    continue
                v = obs_by_id[v_id]
                st, nxt_t = _eval_hop_time(u, arr_t, v)
                if st == "ambiguous":
                    ambiguous_nodes.setdefault(v_id, STATUS_TEXT["ambiguous"])
                    continue
                if st == "revoked":
                    revoked_nodes.setdefault(v_id, STATUS_TEXT["impossible_revoked"])
                    continue
                if st == "before":
                    before_nodes.setdefault(v_id, STATUS_TEXT["impossible_before"])
                    continue
                assert nxt_t is not None
                ek = str(lk.get("edge_kind") or "").lower()
                nxt_rank = rank if ek == "enables" else 1
                nxt_hops = hops + 1
                prev = best_state.get(v_id)
                if prev is not None and (prev[0], prev[1], prev[2]) <= (nxt_t, nxt_rank, nxt_hops):
                    continue
                hop_rec = {
                    "link_id": str(lk.get("link_id") or ""),
                    "from_obs": u_id,
                    "to_obs": v_id,
                    "edge_kind": ek,
                    "shared_entity": str(lk.get("shared_entity") or ""),
                    "reason": str(lk.get("reason") or ""),
                    "t0": nxt_t,
                }
                nxt_path = path + [hop_rec]
                best_state[v_id] = (nxt_t, nxt_rank, nxt_hops, nxt_path)
                heapq.heappush(pq, (nxt_t, nxt_rank, nxt_hops, v_id, nxt_path))
    else:
        for oid in gated_reach:
            if oid != anc_id:
                ambiguous_nodes[oid] = STATUS_TEXT["ambiguous"]

    paths_out = []
    for oid in sorted(obs_by_id):
        if oid == anc_id:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "anchor",
                "status_text": STATUS_TEXT["anchor"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": "",
                "incomplete": bool(search_incomplete),
            }
        elif oid in best_state:
            _, rank, hops, path = best_state[oid]
            st_key = "confirmed" if rank == 0 else "plausible"
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": st_key,
                "status_text": STATUS_TEXT[st_key],
                "hop_count": hops,
                "hops": path,
                "blocked_reason": "",
                "incomplete": bool(search_incomplete),
            }
            paths_out.append(hyp)
        elif oid in ambiguous_nodes:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "ambiguous",
                "status_text": STATUS_TEXT["ambiguous"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["ambiguous"],
                "incomplete": bool(search_incomplete),
            }
        elif oid in revoked_nodes:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "impossible_revoked",
                "status_text": STATUS_TEXT["impossible_revoked"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["impossible_revoked"],
                "incomplete": bool(search_incomplete),
            }
        elif oid in before_nodes or (oid in gated_reach and not search_incomplete):
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "impossible_before",
                "status_text": STATUS_TEXT["impossible_before"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["impossible_before"],
                "incomplete": bool(search_incomplete),
            }
        else:
            st_key = "search_incomplete" if (search_incomplete and oid in gated_reach) else "unlinked"
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": st_key,
                "status_text": STATUS_TEXT[st_key],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT[st_key],
                "incomplete": bool(search_incomplete),
            }
        hypotheses[oid] = hyp

    return {
        "anchor_id": anc_id,
        "observations": list(obs_by_id.values()),
        "aliases": alias_rows,
        "links": all_links,
        "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
        "inference": {
            "anchor_id": anc_id,
            "hypotheses": hypotheses,
            "paths": paths_out,
            "search_incomplete": bool(search_incomplete),
            "incomplete_reason": incomplete_reason,
        },
    }


def persist_evidence(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create ev_* tables if absent and persist observations, occurrences, aliases,
    links, and hypotheses transactionally into `mapper.db`. Never call on read/render paths."""
    dbp = Path(db_path)
    con = sqlite3.connect(str(dbp), timeout=30.0)
    try:
        con.executescript(EV_SCHEMA)
        obs_list = result.get("observations") or []
        alias_list = result.get("aliases") or []
        link_list = result.get("links") or []
        hyps = list(((result.get("inference") or {}).get("hypotheses") or {}).values())
        occ_count = 0
        with con:
            for tbl in EV_TABLES:
                con.execute(f"DELETE FROM {tbl}")
            obs_rows = []
            occ_rows = []
            for o in obs_list:
                oid = str(o.get("obs_id") or "")
                if not oid:
                    continue
                src = str(o.get("source") or "")
                sess = str(o.get("session_id") or "")
                meta = {k: v for k, v in o.items() if k not in (
                    "obs_id", "kind", "subject_typ", "subject_val", "target_typ", "target_val",
                    "source", "time_kind", "t0", "t1", "clock_skew_s", "session_id", "outcome",
                    "summary", "occurrences", "step",
                )}
                obs_rows.append((
                    oid, str(o.get("kind") or "observation"),
                    str(o.get("subject_typ") or ""), str(o.get("subject_val") or ""),
                    str(o.get("target_typ") or ""), str(o.get("target_val") or ""),
                    src, str(o.get("time_kind") or "point"),
                    o.get("t0"), o.get("t1"), float(o.get("clock_skew_s") or 0.0),
                    sess, str(o.get("outcome") or OUTCOME_INFO),
                    str(o.get("summary") or ""), json.dumps(meta) if meta else "",
                ))
                for ot0, ot1, ocnt in _obs_occurrences(o):
                    occ_rows.append((oid, float(ot0), float(ot1), int(ocnt), src, sess))
            con.executemany(
                "INSERT OR REPLACE INTO ev_obs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                obs_rows,
            )
            con.executemany(
                "INSERT OR REPLACE INTO ev_obs_occ VALUES (?, ?, ?, ?, ?, ?)",
                occ_rows,
            )
            occ_count = len(occ_rows)
            con.executemany(
                "INSERT OR REPLACE INTO ev_alias VALUES (?, ?, ?, ?, ?)",
                [(str(a[0]), str(a[1]), str(a[2]), str(a[3]), str(a[4]) if len(a) > 4 else "")
                 for a in alias_list if len(a) >= 4],
            )
            link_rows = []
            for idx, lk in enumerate(link_list):
                lid = str(lk.get("link_id") or f"L{idx + 1}")
                meta = {k: v for k, v in lk.items() if k not in (
                    "link_id", "from_obs", "to_obs", "edge_kind", "reason", "shared_entity", "t0", "t1",
                )}
                link_rows.append((
                    lid, str(lk.get("from_obs") or ""), str(lk.get("to_obs") or ""),
                    str(lk.get("edge_kind") or "context"), str(lk.get("reason") or ""),
                    str(lk.get("shared_entity") or ""), lk.get("t0"), lk.get("t1"),
                    json.dumps(meta) if meta else "",
                ))
            con.executemany(
                "INSERT OR REPLACE INTO ev_link VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                link_rows,
            )
            hyp_rows = []
            for h in hyps:
                hyp_rows.append((
                    str(h.get("hyp_id") or ""), str(h.get("anchor_id") or ""), str(h.get("target_id") or ""),
                    str(h.get("status") or "unlinked"), str(h.get("status_text") or STATUS_TEXT["unlinked"]),
                    int(h.get("hop_count") or 0), json.dumps(h.get("hops") or []),
                    str(h.get("blocked_reason") or ""), 1 if h.get("incomplete") else 0,
                ))
            con.executemany(
                "INSERT OR REPLACE INTO ev_hypothesis VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                hyp_rows,
            )
        return {"ev_obs": len(obs_rows), "ev_obs_occ": occ_count, "ev_alias": len(alias_list),
                "ev_link": len(link_rows), "ev_hypothesis": len(hyp_rows)}
    finally:
        con.close()


def read_evidence_ro(db_path: str | Path) -> dict | None:
    """Read-only accessor for ev_* tables using SQLite `?mode=ro`.
    NEVER executes DDL or writes. Returns None cleanly on legacy databases without ev_* tables."""
    dbp = Path(db_path)
    if not dbp.is_file():
        return None
    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(EV_TABLES).issubset(tables):
            return None
        obs = [dict(zip(
            ("obs_id", "kind", "subject_typ", "subject_val", "target_typ", "target_val",
             "source", "time_kind", "t0", "t1", "clock_skew_s", "session_id", "outcome", "summary", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_obs")]
        occ_by_obs: dict[str, list[tuple[float, float, int]]] = {}
        for oid, t, end_t, cnt in con.execute("SELECT obs_id, t, end_t, count FROM ev_obs_occ ORDER BY obs_id, t"):
            occ_by_obs.setdefault(oid, []).append((float(t), float(end_t if end_t is not None else t), int(cnt)))
        for o in obs:
            o["occurrences"] = occ_by_obs.get(o["obs_id"], [])
        aliases = [tuple(r) for r in con.execute("SELECT * FROM ev_alias")]
        links = [dict(zip(
            ("link_id", "from_obs", "to_obs", "edge_kind", "reason", "shared_entity", "t0", "t1", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_link")]
        hyps = {}
        for r in con.execute("SELECT * FROM ev_hypothesis"):
            h = dict(zip(
                ("hyp_id", "anchor_id", "target_id", "status", "status_text",
                 "hop_count", "hops_json", "blocked_reason", "incomplete"),
                r,
            ))
            h["hops"] = json.loads(h.pop("hops_json") or "[]")
            h["incomplete"] = bool(h["incomplete"])
            hyps[h["target_id"]] = h
        return {
            "observations": obs,
            "aliases": aliases,
            "links": links,
            "hypotheses": hyps,
        }
    except sqlite3.Error:
        return None
    finally:
        if con is not None:
            con.close()
