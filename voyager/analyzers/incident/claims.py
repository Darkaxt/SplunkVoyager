"""Stage E (f): one claim/evidence model.

Each material claim the report makes names the exact observed witnesses that support it and those that oppose it,
taken from the decision that produced it, never from shared time alone:

- `use`: an exposed password (or token) was used. Support is its exposure plus each hop the temporal engine
  accepted from it, on the exact landing witness; a reset of the same principal before any use, or a failed logon of
  it, opposes. Exposure alone is "not shown", never use.
- `request` / `execution`: a request with no observed effect stays a request ("not shown"); a command that ran is an
  execution, preceded by its request only when the engine accepted that hop.
- `verdict`: the competing explanations; what supports one side opposes the other.

A witness is one observation at one exact time, with its source, episodes and the proof reference of that very event
(the occurrence's own reference, or the exact event read back from the store). A witness two claims share is one
witness (one id), so selecting it from either side focuses the same evidence. When no stored row backs a witness its
proof is "unavailable", never guessed. Claims carry names and references only, never a credential's value."""
import json

from voyager.analyzers.incident import temporal

USE_STATUSES = ("confirmed", "plausible", "used_after_reset")
_EFFECT = (temporal.OUTCOME_EFFECT, "success")
_REQUEST = (temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_TRANSPORT_SUCCESS)
_RESET_KINDS = temporal._PASSWORD_INVALIDATING_KINDS


def _ref_at(o, t, wres):
    """The proof reference of the event of `o` at exact time `t`: '' when no stored row backs it."""
    occs = temporal._obs_occurrences_with_proof(o)
    for o0, _o1, _c, pref in occs:
        if o0 == t and pref:
            return pref
    if wres is None:
        return ""
    for o0, o1, cnt, _p in occs:
        if o0 < t <= o1 and cnt > 1:
            got = wres(o, o0, o1)
            if isinstance(got, dict) and not got.get("incomplete"):
                return next((p for et, p in got.get("events") or () if et == t and p), "")
    return ""


def _first_t(o, after=None):
    for o0, o1, _c in temporal._obs_occurrences(o):
        for t in (o0, o1):
            if after is None or t >= after:
                return t
    return None


def _obs_ids(x):
    """An explanation's supporting observations, as the behaviour result or its stored row carries them."""
    ids = x.get("supporting_obs")
    if ids is None:
        try:
            ids = json.loads(x.get("supporting_obs_json") or "[]")
        except (TypeError, ValueError):
            ids = []
    return [str(i) for i in ids or ()]


def build(ev_model, beh=None, meta=None, creds=()):
    """{"claims": [...], "witnesses": [...]} for one temporal evidence model (and the behaviour explanations).
    `creds`: the report's credentials ({ref, account, t0, source, eps, token}); one the engine holds no exposure
    observation of (no named account) is still claimed exposed, on its own Credentials found row."""
    ev_model = ev_model or {}
    obs = {str(o.get("obs_id") or ""): o for o in ev_model.get("observations") or () if o.get("obs_id")}
    inf = ev_model.get("inference") or {}
    hyps = inf.get("hypotheses") or {}
    ctx = ev_model.get("hop_ctx") or {}
    wres = ctx.get("witness_resolver")
    accts = ctx.get("accts_by_obs") or {}
    meta = meta or {}
    witnesses, wid = [], {}

    def w(oid, t):
        o = obs.get(oid)
        if o is None or t is None:
            return None
        key = (oid, float(t))
        if key not in wid:
            ref = _ref_at(o, float(t), wres)
            eps = [str(e) for e in list((meta.get(oid) or {}).get("episodes") or ()) + list(o.get("episodes") or ())]
            wid[key] = f"W{len(witnesses) + 1}"
            witnesses.append({"id": wid[key], "obs": oid, "t": float(t), "source": str(o.get("source") or ""),
                              "eps": list(dict.fromkeys(eps)), "kind": str(o.get("kind") or ""),
                              "summary": str(o.get("summary") or ""), "ref": ref,
                              "proof": "stored" if ref else "unavailable"})
        return wid[key]

    def edge(oid, t, role, reason=""):
        x = w(oid, t)
        return {"w": x, "role": role, "reason": reason} if x else None

    # the hops the engine accepted, each on its exact landing witness, in hypothesis order
    hops = []
    seen = set()
    for h in hyps.values():
        st = str(h.get("status") or "")
        if st not in USE_STATUSES:
            continue
        for hp in h.get("hops") or ():
            k = (hp.get("from_obs"), hp.get("to_obs"), hp.get("t0"))
            if k not in seen and hp.get("t0") is not None:
                seen.add(k)
                hops.append(dict(hp, status=st))
    landing = {}
    for hp in hops:
        landing.setdefault(hp["to_obs"], hp["t0"])

    claims = []

    def add(kind, status, text, support, oppose, **kw):
        claims.append(dict({"id": f"C{len(claims) + 1}", "kind": kind, "status": status, "text": text,
                            "support": [e for e in support if e], "oppose": [e for e in oppose if e]}, **kw))

    # exposure / use
    for oid, o in obs.items():
        if str(o.get("kind") or "").lower() != "cred_exposed" or o.get("t0") is None:
            continue
        t_exp = float(o["t0"])
        who = str(o.get("target_val") or "an account")
        ref = str(o.get("cred_ref") or "")
        what = "token" if str(o.get("cred_kind") or "") == "token" else "password"
        name = f"{what} of {who}" + (f" ({ref})" if ref else "")
        support = [edge(oid, t_exp, "exposure", "exposed here")]
        used = [hp for hp in hops if hp.get("from_obs") == oid]
        after_reset = any(hp["status"] == "used_after_reset" for hp in used)
        support += [edge(hp["to_obs"], hp["t0"], "use", hp.get("reason") or "") for hp in used]
        first_use = min((hp["t0"] for hp in used), default=None)
        mine = accts.get(oid) or set()
        oppose = []
        resets = []
        for rid, r in obs.items():
            if str(r.get("kind") or "") != "revocation" or not (accts.get(rid, set()) & mine) or r.get("t0") is None:
                continue
            if str(r.get("revocation_kind") or "").lower() in _RESET_KINDS and float(r["t0"]) >= t_exp:
                resets.append((float(r["t0"]), rid))
        if not resets and o.get("revoked_at") is not None and \
                str(o.get("revoked_kind") or "").lower() in _RESET_KINDS:
            resets.append((float(o["revoked_at"]), None))
        for rt, rid in sorted(resets, key=lambda x: (x[0], x[1] or "")):
            if first_use is not None and rt > first_use and not after_reset:
                continue                    # a reset after the use does not oppose it
            if rid is None:                 # recorded with the credential only: no stored row of its own
                key = (oid, rt)
                if key not in wid:
                    wid[key] = f"W{len(witnesses) + 1}"
                    witnesses.append({"id": wid[key], "obs": oid, "t": rt, "source": str(o.get("source") or ""),
                                      "eps": [], "kind": "revocation", "summary": "password reset", "ref": "",
                                      "proof": "unavailable"})
                e = {"w": wid[key], "role": "reset", "reason": "password reset"}
            else:
                e = edge(rid, rt, "reset", "password reset")
            (support if after_reset else oppose).append(e)
        if first_use is None:
            for fid, f in obs.items():
                if str(f.get("kind") or "") in temporal._LOGON_KINDS and str(f.get("outcome") or "") == \
                        temporal.OUTCOME_FAILED and accts.get(fid, set()) & mine:
                    oppose.append(edge(fid, _first_t(f, t_exp), "failed", "logon failed"))
        if first_use is not None:
            status, text = "shown", f"The {name} was used" + (" after it was reset" if after_reset else "")
        elif [e for e in oppose if e]:
            status, text = "against", f"The {name} was exposed; its use is contradicted"
        else:
            status, text = "not shown", f"The {name} was exposed; no use of it was found"
        add("use", status, text, support, oppose, cred=ref)

    # a credential the engine could not tie to an account: exposed, its use not examined
    done = {c.get("cred") for c in claims}
    for c in creds or ():
        ref = str(c.get("ref") or "")
        if not ref or ref in done or c.get("t0") is None:
            continue
        done.add(ref)
        what = "token" if c.get("token") else "password"
        who = str(c.get("account") or "")
        key = (f"cred:{ref}", float(c["t0"]))
        if key not in wid:
            wid[key] = f"W{len(witnesses) + 1}"
            witnesses.append({"id": wid[key], "obs": key[0], "t": key[1], "source": str(c.get("source") or ""),
                              "eps": [str(e) for e in c.get("eps") or ()], "kind": "cred_exposed",
                              "summary": f"{what} {ref} in clear", "ref": key[0], "proof": "stored"})
        add("use", "not shown", f"The {what} " + (f"of {who} ({ref})" if who else ref) +
            " was exposed; no use of it was found", [{"w": wid[key], "role": "exposure", "reason": "exposed here"}],
            [], cred=ref)

    # request / execution
    for oid, o in obs.items():
        k = str(o.get("kind") or "").lower()
        out = str(o.get("outcome") or "").lower()
        if k in ("anchor", "context", "cred_exposed") or o.get("t0") is None:
            continue
        summ = str(o.get("summary") or k)
        if out in _REQUEST:
            fails = [edge(x["to_obs"], _first_t(obs[x["to_obs"]]), "failed", "failed")
                     for x in ev_model.get("links") or ()
                     if x.get("from_obs") == oid and str((obs.get(x.get("to_obs")) or {}).get("outcome") or "")
                     == temporal.OUTCOME_FAILED]
            add("request", "not shown", f"{summ}: sent; no effect of it was seen",
                [edge(oid, _first_t(o), "request", "sent")], fails)
        elif k == "execution" and str(o.get("seen") or "") == "ran" and out in _EFFECT:   # ran as a process
            t_run = landing.get(oid)
            by = [hp for hp in hops if hp.get("to_obs") == oid and str((obs.get(hp.get("from_obs")) or {})
                                                                       .get("kind") or "") not in ("anchor", "cred_exposed")]
            support = [edge(hp["from_obs"], landing.get(hp["from_obs"], _first_t(obs[hp["from_obs"]])), "request",
                            hp.get("reason") or "") for hp in by]
            support.append(edge(oid, t_run if t_run is not None else _first_t(o), "execution", "ran"))
            add("execution", "shown", summ, support, [])

    # competing explanations: what supports one side opposes the other
    exps = [x for x in ((beh or {}).get("explanations") or ()) if x.get("kind") in ("compromise", "benign")]

    def sup(x):
        return [edge(s, landing.get(s, _first_t(obs[s])), "support", "") for s in _obs_ids(x) if s in obs]
    for x in exps:
        others = [e for y in exps if y is not x for e in sup(y)]
        mine_s = sup(x)
        if not [e for e in mine_s + others if e]:
            continue                        # no witness either way: nothing to claim
        status = "shown" if [e for e in mine_s if e] else ("against" if [e for e in others if e] else "not shown")
        add("verdict", status, str(x.get("title") or x.get("kind")), mine_s,
            [dict(e, role="against") for e in others if e], exp=str(x.get("exp_id") or ""))
    merged, by = [], {}
    for c in claims:
        k = (c["kind"], c["status"], c["text"]) if c["kind"] in ("request", "execution") else None
        if k is None or k not in by:
            if k is not None:
                by[k] = c
            merged.append(c)
            continue
        m = by[k]
        for side in ("support", "oppose"):
            m[side] += [e for e in c[side] if e["w"] not in {x["w"] for x in m[side]}]
    for i, c in enumerate(merged, 1):
        c["id"] = f"C{i}"
    return {"claims": merged, "witnesses": witnesses}
