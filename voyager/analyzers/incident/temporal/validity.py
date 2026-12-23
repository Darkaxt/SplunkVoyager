"""Whether one hop may happen in time: clock uncertainty, revocation and TTL, and landing on an observed
witness time."""
from __future__ import annotations

import bisect

from voyager.analyzers.incident.temporal.observations import _is_successful_logon_obs, _obs_occurrences
from voyager.analyzers.incident.temporal.vocab import (
    _PASSWORD_RESET_KINDS, _TEMP_BLOCK_KINDS, _TOKEN_SESSION_REV_KINDS, DEFAULT_SOURCE_CLOCK_SKEW_S,
)


def _pair_clock_skew(u: dict, v: dict) -> tuple[float, float, float]:
    """Return `(u_skew, v_skew, combined_skew)` for comparing observation `u` and `v`.
    Same non-empty source -> 0s skew (single clock domain). Cross-source uses each observation's
    explicit `clock_skew_s` (defaulting to DEFAULT_SOURCE_CLOCK_SKEW_S when omitted)."""
    u_src = str(u.get("source") or "").strip().lower()
    v_src = str(v.get("source") or "").strip().lower()
    if u_src and v_src and u_src == v_src and u.get("clock_skew_s") is None and v.get("clock_skew_s") is None:
        return 0.0, 0.0, 0.0
    if u_src and v_src and u_src == v_src:
        # Same clock domain unless a test explicitly supplied a non-default skew
        us = float(u.get("clock_skew_s") or 0.0)
        vs = float(v.get("clock_skew_s") or 0.0)
        if us == DEFAULT_SOURCE_CLOCK_SKEW_S and vs == DEFAULT_SOURCE_CLOCK_SKEW_S:
            return 0.0, 0.0, 0.0
    u_skew = max(0.0, float(u["clock_skew_s"])) if u.get("clock_skew_s") is not None else DEFAULT_SOURCE_CLOCK_SKEW_S
    v_skew = max(0.0, float(v["clock_skew_s"])) if v.get("clock_skew_s") is not None else DEFAULT_SOURCE_CLOCK_SKEW_S
    return u_skew, v_skew, u_skew + v_skew


def _any_in(times, t0, t1):
    """Whether any of these times (sorted) is in [t0, t1]."""
    i = bisect.bisect_left(times, t0)
    return i < len(times) and times[i] <= t1


def _ended(times, since, u_skew, limit):
    """Whether any of these times (sorted) is at or after `since` and, with the clock's doubt, before `limit`: the
    first one from `since` on is."""
    i = bisect.bisect_left(times, since)
    return i < len(times) and limit > times[i] + u_skew


def _check_revocation_at(
    u: dict,
    v: dict,
    v_t0: float,
    u_skew: float,
    v_skew: float,
    rev_ctx: dict | None,
    *,
    u_arr_t: float | None = None,
) -> str:
    """Return '', 'revoked', or 'used_after_reset' for moving from `u` to `v` at `v_t0`.

    Rules:
      - Explicit TTL expiry (`time_kind == 'valid_interval'` and `u.t1`) -> 'revoked'.
      - Only password reset/change of the same canonical principal, or account deletion, invalidates
        an exposed password; a later successful logon of that same principal after password reset/change
        returns 'used_after_reset' ("the account was used after its password was reset").
      - Lockout and disable are temporary: they block use ONLY until a later unlock/enable OR until
        any later successful logon of that canonical principal.
      - Token/session revoke or expiry applies ONLY to a token/session credential, NEVER to a password.
    """
    u_tk = str(u.get("time_kind") or "").strip().lower()
    u_cred_kind = str(u.get("cred_kind") or "password").strip().lower()
    u_sess = str(u.get("session_id") or "").strip().lower()
    u_t0 = float(u["t0"]) if u.get("t0") is not None else None
    u_id = str(u.get("obs_id") or "")
    v_id = str(v.get("obs_id") or "")
    accts_by_obs = (rev_ctx or {}).get("accts_by_obs") or {}
    u_accts = accts_by_obs.get(u_id) or set()
    v_accts = accts_by_obs.get(v_id) or set()
    same_principal = bool(u_accts & v_accts)
    v_succ_logon = _is_successful_logon_obs(v)

    # 1. Explicit TTL expiry on valid_interval
    if u_tk == "valid_interval" and u.get("t1") is not None:
        if (v_t0 - v_skew) > (float(u["t1"]) + u_skew):
            return "revoked"

    # 2. Explicit scalar revoked_at on `u` (direct API or pre-resolved)
    if u.get("revoked_at") is not None:
        rev_t = float(u["revoked_at"])
        rk = str(u.get("revoked_kind") or "").strip().lower()
        if rk in _TOKEN_SESSION_REV_KINDS and u_cred_kind != "token":
            pass
        elif rk in _TEMP_BLOCK_KINDS:
            if (v_t0 - v_skew) > (rev_t + u_skew):
                lifted = False
                if rev_ctx and u_accts:
                    for acct in u_accts:
                        if any(_any_in(rev_ctx[k].get(acct, ()), rev_t, v_t0 + v_skew)
                               for k in ("reactivations", "succ_logons")):
                            lifted = True
                            break
                if not lifted and not (v_succ_logon and same_principal):
                    return "revoked"
        elif (v_t0 - v_skew) > (rev_t + u_skew):
            if rk in _PASSWORD_RESET_KINDS and v_succ_logon and same_principal:
                return "used_after_reset"
            return "revoked"

    # 3. Structured revocation / reactivation observations for the SAME canonical principal
    if not rev_ctx or not u_accts:
        return ""
    u_kind_l = str(u.get("kind") or "").strip().lower()
    if u_kind_l != "cred_exposed":
        # Non-cred_exposed observations (e.g. pre-reset logon / logon_source / execution) MUST NOT
        # causally bridge across a password reset or account deletion for a shared canonical principal!
        # Use the exact arrival time `u_arr_t` when traversing from a specific occurrence of a recurring obs.
        u_ref_t = float(u_arr_t) if u_arr_t is not None else u_t0
        if u_ref_t is None:
            return ""
        shared_accts = u_accts & v_accts
        if not shared_accts:
            return ""
        for acct in shared_accts:
            if any(_ended(rev_ctx[k].get(acct, ()), u_ref_t, u_skew, v_t0 - v_skew)
                   for k in ("acct_deletes", "pw_resets")):
                return "revoked"
        return ""
    if u_t0 is None:
        return ""

    for acct in u_accts:
        # 3a. Account deletion invalidates password/credential permanently
        if _ended(rev_ctx["acct_deletes"].get(acct, ()), u_t0, u_skew, v_t0 - v_skew):
            return "revoked"

        # 3b. Password reset/change invalidates exposed password; later successful logon of same principal
        #     is surfaced explicitly as 'used_after_reset' (attacker persistence signal).
        if u_cred_kind != "token":
            if _ended(rev_ctx["pw_resets"].get(acct, ()), u_t0, u_skew, v_t0 - v_skew):
                return "used_after_reset" if v_succ_logon and acct in v_accts else "revoked"

            # 3c. Temporary lockout / disable blocks ONLY until unlock/enable OR any later successful logon: the last
            #     one before `v` decides, as what lifts it lifts every earlier one
            blocks = rev_ctx["temp_blocks"].get(acct, ())
            i = bisect.bisect_left(blocks, v_t0 - v_skew, key=lambda t: t + u_skew) - 1
            if i >= 0 and blocks[i] >= u_t0 and not any(
                    _any_in(rev_ctx[k].get(acct, ()), blocks[i], v_t0 + v_skew) for k in ("reactivations", "succ_logons")):
                return "revoked"
        else:
            # 3d. Token/session revoke or expiry applies ONLY to token/session credentials (never passwords)
            for t_tr, tr_sess in rev_ctx["token_revs"].get(acct, ()):
                if t_tr >= u_t0 and (v_t0 - v_skew) > (t_tr + u_skew):
                    if not u_sess or not tr_sess or u_sess == tr_sess:
                        return "revoked"

    return ""


def _eval_hop_time(
    u: dict,
    u_arr: float,
    v: dict,
    *,
    anchor_link: bool = False,
    rev_ctx: dict | None = None,
    witness_resolver=None,
) -> tuple[str, float | None]:
    """Evaluate forward temporal validity of moving from `u` (arrived at `u_arr`) to `v`.

    Strict witness invariant (Finding 3):
      - A hop may ONLY land on an ACTUAL observed witness timestamp at or after arrival (`u_arr`).
      - NEVER invents an arrival inside a span `(o0, o1)` where nothing was observed.
      - Revocation is ALWAYS checked at the exact landing witness timestamp `t_w` (not at an earlier `o0`).
      - Legacy first-last spans (`o0 < o1`) are NEVER treated as continuous access (evaluated ONLY at
        concrete observed endpoints `[o0, o1]`, or exact store witnesses via `witness_resolver` when `count > 2`).
    """
    u_skew, v_skew, comb_skew = (0.0, 0.0, 0.0) if anchor_link else _pair_clock_skew(u, v)

    v_kind = str(v.get("time_kind") or "point").strip().lower()
    if v_kind == "unknown" or (v.get("t0") is None and not v.get("occurrences")):
        return "ambiguous", None

    def _eval_witnesses(witness_times: list[float]) -> tuple[str, float | None, bool, bool, float | None, bool]:
        saw_ambig = False
        saw_uar = False
        uar_t: float | None = None
        saw_rev = False
        for t_w in witness_times:
            if t_w < u_arr - comb_skew:
                continue
            if comb_skew > 0 and t_w <= u_arr + comb_skew:
                saw_ambig = True
                continue
            rev_st = _check_revocation_at(u, v, t_w, u_skew, v_skew, rev_ctx, u_arr_t=u_arr)
            if rev_st == "used_after_reset":
                saw_uar = True
                if uar_t is None or t_w < uar_t:
                    uar_t = t_w
                continue
            if rev_st == "revoked":
                saw_rev = True
                continue
            return "ok", t_w, saw_ambig, saw_uar, uar_t, saw_rev
        return "", None, saw_ambig, saw_uar, uar_t, saw_rev

    if v_kind == "recurring":
        occs = _obs_occurrences(v)
        if not occs:
            return "ambiguous", None
        saw_ambig = False
        saw_used_after_reset = False
        uar_best_t: float | None = None
        saw_revoked = False
        saw_incomplete = False
        for o0, o1, cnt in occs:
            if o1 < u_arr - comb_skew:
                continue
            if o0 == o1:
                w_times = [o0]
            elif cnt > 2 and o0 < u_arr + comb_skew and witness_resolver is not None:
                resolved = witness_resolver(v, o0, o1)
                if isinstance(resolved, dict):
                    if resolved.get("incomplete"):
                        saw_incomplete = True
                        continue
                    r_ts = resolved.get("times") or ()
                    w_times = sorted(set(r_ts)) if r_ts else [o0, o1]
                else:
                    w_times = sorted(set(resolved)) if resolved else [o0, o1]
            else:
                # Concrete observed endpoints only — NEVER invent an unobserved interior point!
                w_times = [o0, o1]
            st_w, land_t, amb, uar, ut, rev = _eval_witnesses(w_times)
            if st_w == "ok":
                return "ok", land_t
            if amb:
                saw_ambig = True
            if uar:
                saw_used_after_reset = True
                if ut is not None and (uar_best_t is None or ut < uar_best_t):
                    uar_best_t = ut
            if rev:
                saw_revoked = True
        if saw_incomplete:
            return "incomplete", None
        if saw_used_after_reset:
            return "used_after_reset", uar_best_t if uar_best_t is not None else occs[-1][1]
        if saw_ambig:
            return "ambiguous", None
        if saw_revoked:
            return "revoked", None
        return "before", None

    v0 = float(v["t0"])
    v1 = float(v["t1"]) if v.get("t1") is not None else v0
    if v1 < v0:
        v1 = v0
    # Legacy first-last spans on `point` are also NEVER continuous access: only concrete endpoints `[v0, v1]`!
    w_pts = [v0] if v0 == v1 else [v0, v1]
    st_w, land_t, saw_ambig, saw_uar, uar_t, saw_rev = _eval_witnesses(w_pts)
    if st_w == "ok":
        return "ok", land_t
    if saw_uar:
        return "used_after_reset", uar_t if uar_t is not None else v1
    if saw_ambig:
        return "ambiguous", None
    if saw_rev:
        return "revoked", None
    return "before", None
