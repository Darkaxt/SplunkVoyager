"""Stage E (f): one claim/evidence model.

Each material claim the report makes names the exact observed witnesses that support it and those that oppose it,
taken from the decision that produced it, never from shared time alone:

- `use`: an exposed password (or token) was used. The engine links an exposure to later activity by account
  identity only, so a logon or other activity of the account makes use of that very credential "possible", on the
  exact witness, never shown. A reset of a password (revocation or expiry of a token, each only for its own kind)
  between the exposure and the account's first logon opposes it; a failed logon does not. Exposure alone is
  "not shown". Each hop carries the engine's decision about its own destination.
- `request` / `execution`: a request with no observed effect stays a request ("not shown"); an execution is an
  observation seen running as a process, preceded by what the engine accepted as leading to it (a request, a logon).
- `verdict`: the behaviour engine's competing explanations with its own decision (lead, eliminated, ...); a
  contradiction the engine scoped to its own observations opposes on exactly those witnesses, one it keeps none for
  is stated as it is, with no witness.

A witness is one observation at one exact time, with its source, episodes and the proof reference of that very event
(the occurrence's own reference, or the exact event read back from the store). A witness two claims share is one
witness (one id), so selecting it from either side focuses the same evidence. When no stored row backs a witness its
proof is "unavailable", never guessed. Claims carry names and references only, never a credential's value."""
import json
from collections import defaultdict

from voyager.analyzers.incident import temporal

_EFFECT = (temporal.OUTCOME_EFFECT, "success")
_REQUEST = (temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_TRANSPORT_SUCCESS)
_VERDICT = {"lead": "shown", "eliminated": "against", "unsupported": "not shown"}
_ENDED = {"password_reset": "reset", "password_change": "changed", "account_deleted": "deleted with its account",
          "token_revoked": "revoked", "token_expired": "expired", "session_revoked": "revoked with its session",
          "session_expired": "expired with its session", "logoff": "ended at logoff"}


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


def _json_list(x, key):
    """A list an explanation carries directly, or as its stored row's JSON column."""
    v = x.get(key)
    if v is None:
        try:
            v = json.loads(x.get(key + "_json") or "[]")
        except (TypeError, ValueError):
            v = []
    return [str(i) for i in v or ()]


def build(ev_model, beh=None, meta=None, creds=()):
    """{"claims": [...], "witnesses": [...]} for one temporal evidence model (and the behaviour explanations).
    `creds`: the report's credentials ({ref, account, t0, source, eps, token}); one the engine holds no exposure
    observation of (no named account) is claimed exposed on its own Credentials found row, its use not examined.
    No temporal model (the engine failed): no claims, since none could be decided."""
    if not ev_model or not ev_model.get("observations"):
        return {"claims": [], "witnesses": []}
    obs = {str(o.get("obs_id") or ""): o for o in ev_model["observations"] if o.get("obs_id")}
    hyps = (ev_model.get("inference") or {}).get("hypotheses") or {}
    ctx = ev_model.get("hop_ctx") or {}
    wres = ctx.get("witness_resolver")
    accts = ctx.get("accts_by_obs") or {}
    meta = meta or {}
    witnesses, wid = [], {}

    def w(oid, t, **extra):
        """One witness per (observation, exact time). `extra` describes one with no observation of its own (a
        credential's row, a reset recorded with the credential)."""
        o = obs.get(oid)
        if t is None or (o is None and not extra):
            return None
        key = (oid, float(t))
        if key not in wid:
            src = o if o is not None else extra
            ref = _ref_at(o, float(t), wres) if o is not None else extra.get("ref", "")
            eps = [str(e) for e in list((meta.get(oid) or {}).get("episodes") or ())
                   + list(src.get("episodes") or ()) + list(extra.get("eps") or ())]
            wid[key] = f"W{len(witnesses) + 1}"
            witnesses.append({"id": wid[key], "obs": oid, "t": float(t), "source": str(src.get("source") or ""),
                              "eps": list(dict.fromkeys(eps)), "kind": str(src.get("kind") or ""),
                              "summary": str(src.get("summary") or ""), "ref": ref,
                              "proof": "stored" if ref else "unavailable"})
        return wid[key]

    def edge(oid, t, role, reason="", contradiction="", **extra):
        x = w(oid, t, **extra)
        if not x:
            return None
        rec = {"w": x, "role": role, "reason": reason}
        if contradiction:
            rec["contradiction"] = contradiction
        return rec

    # the hops the engine accepted, each on its exact landing witness, with the status of the path it is on;
    # visit each shared _HopCell once so walking all hypotheses stays O(N) with identical output
    out_hops, in_hops = defaultdict(list), defaultdict(list)
    landing, seen, visited_cells = {}, set(), set()
    for h in hyps.values():
        raw_h = h.get("hops")
        cell = getattr(raw_h, "_cell", None)
        if cell is not None:
            suffix = []
            c = cell
            while c is not None and id(c) not in visited_cells:
                visited_cells.add(id(c))
                suffix.append(c.hop)
                c = c.prev
            h_iter = reversed(suffix)
        else:
            h_iter = raw_h or ()
        for hp in h_iter:
            k = (hp.get("from_obs"), hp.get("to_obs"), hp.get("t0"))
            # each hop carries the engine's decision about its own destination, not the path it was read from
            st = str((hyps.get(hp.get("to_obs")) or {}).get("status") or "")
            if k in seen or hp.get("t0") is None or st not in ("confirmed", "plausible", "used_after_reset"):
                continue
            seen.add(k)
            hp = dict(hp, status=st)
            out_hops[hp["from_obs"]].append(hp)
            in_hops[hp["to_obs"]].append(hp)
            landing.setdefault(hp["to_obs"], hp["t0"])

    # what opposes use of a credential itself: its reset (password) or revocation/expiry (token), by account, read once
    revs = defaultdict(list)
    for oid, o in obs.items():
        if str(o.get("kind") or "") == "revocation" and o.get("t0") is not None:
            for a in accts.get(oid) or ():
                revs[a].append((float(o["t0"]), oid, str(o.get("revocation_kind") or "").lower(),
                                str(o.get("session_id") or "").strip().lower()))

    claims = []

    def add(kind, status, text, support, oppose, **kw):
        claims.append(dict({"kind": kind, "status": status, "text": text,
                            "support": [e for e in support if e], "oppose": [e for e in oppose if e]}, **kw))

    # exposure / use
    done = set()
    for oid, o in obs.items():
        if str(o.get("kind") or "").lower() != "cred_exposed" or o.get("t0") is None:
            continue
        t_exp = float(o["t0"])
        who = str(o.get("target_val") or "an account")
        ref = str(o.get("cred_ref") or "")
        token = str(o.get("cred_kind") or "") == "token"
        what = "token" if token else "password"
        name = f"{what} of {who}" + (f" ({ref})" if ref else "")
        done.add(ref)
        hops = out_hops.get(oid, ())
        logon = [hp for hp in hops if hp["status"] == "confirmed"
                 and str(obs[hp["to_obs"]].get("kind") or "") in temporal._LOGON_KINDS
                 and str(obs[hp["to_obs"]].get("outcome") or "") in _EFFECT]
        after = [hp for hp in hops if hp["status"] == "used_after_reset"]
        other = [hp for hp in hops if hp not in logon and hp not in after
                 and str(obs[hp["to_obs"]].get("outcome") or "") in _EFFECT]
        # the engine ties these to the exposure by account identity only: they show the ACCOUNT logged on or was
        # active, never which password or token it used, so use of the exposed one stays possible, not shown
        first_use = min((hp["t0"] for hp in logon), default=None)
        support = [edge(oid, t_exp, "exposure", "exposed here")]
        support += [edge(hp["to_obs"], hp["t0"], "account logon", hp.get("reason") or "") for hp in logon]
        support += [edge(hp["to_obs"], hp["t0"], "account activity", hp.get("reason") or "") for hp in other]
        kinds = temporal._TOKEN_SESSION_REV_KINDS if token else temporal._PASSWORD_INVALIDATING_KINDS
        sess = str(o.get("session_id") or "").strip().lower()
        resets = {(t, rid, rk) for a in accts.get(oid) or () for t, rid, rk, rs in revs.get(a, ())
                  if rk in kinds and t >= t_exp and (first_use is None or t <= first_use)
                  and not (token and sess and rs and rs != sess)}          # a token only by its own session
        if not resets and o.get("revoked_at") is not None and str(o.get("revoked_kind") or "").lower() in kinds:
            rt = float(o["revoked_at"])
            if rt >= t_exp and (first_use is None or rt <= first_use):
                resets.add((rt, None, str(o.get("revoked_kind")).lower()))
        oppose = []
        for rt, rid, rk in sorted(resets, key=lambda x: (x[0], x[1] or "")):
            word = _ENDED.get(rk, "ended")
            if rid is None:                 # recorded with the credential only: no stored row of its own
                oppose.append(edge(f"{oid}#reset", rt, word, word, kind="revocation", source=o.get("source"),
                                   summary=f"{what} {word}"))
            else:
                oppose.append(edge(rid, rt, word, f"{word} after the exposure"))
        support += [edge(hp["to_obs"], hp["t0"], "logon after reset", hp.get("reason") or "") for hp in after]
        if [e for e in oppose if e]:
            first = min(resets)[2]
            status, text = "against", f"The {name} was {_ENDED.get(first, 'ended')} after it was exposed" + (
                "; the account logged on afterwards" if logon or after else "")
        elif logon:
            status, text = "possible", (f"The account logged on after the {name} was exposed; "
                                        f"use of that {what} itself is not established")
        elif other or after:
            status, text = "possible", (f"The account was active after the {name} was exposed; "
                                        f"use of that {what} itself is not established")
        else:
            status, text = "not shown", f"The {name} was exposed; no use of it was found"
        add("use", status, text, support, oppose, cred=ref)

    # a credential the engine could not tie to an account: exposed, its use not examined
    for c in creds or ():
        ref = str(c.get("ref") or "")
        if not ref or ref in done or c.get("t0") is None:
            continue
        done.add(ref)
        what = "token" if c.get("token") else "password"
        who = str(c.get("account") or "")
        e = edge(f"cred:{ref}", c["t0"], "exposure", "exposed here", ref=f"cred:{ref}", kind="cred_exposed",
                 source=c.get("source"), summary=f"{what} {ref} in clear", eps=[str(x) for x in c.get("eps") or ()])
        add("use", "not examined", f"The {what} " + (f"of {who} ({ref})" if who else ref) +
            " was exposed; its use was not examined (no account named)", [e], [], cred=ref)

    # request / execution
    for oid, o in obs.items():
        k = str(o.get("kind") or "").lower()
        out = str(o.get("outcome") or "").lower()
        if k in ("anchor", "context", "cred_exposed") or o.get("t0") is None:
            continue
        summ = str(o.get("summary") or k)
        if out in _REQUEST:
            add("request", "not shown", f"{summ}: sent; no effect of it was seen",
                [edge(oid, _first_t(o), "request", "sent")], [])
        elif k == "execution" and str(o.get("seen") or "") == "ran" and out in _EFFECT:   # ran as a process
            t_run = landing.get(oid, _first_t(o))
            support = []
            for hp in in_hops.get(oid, ()):
                f = obs.get(hp["from_obs"]) or {}
                fk = str(f.get("kind") or "")
                if fk in ("anchor", "cred_exposed"):
                    continue
                t_f = landing.get(hp["from_obs"], _first_t(f))
                if t_f is None or t_run is None or t_f > t_run:
                    continue                # only what came before it
                role = "logon" if fk in temporal._LOGON_KINDS else (
                    "request" if f.get("seen") == "sent" or fk in ("attempt", "exploit", "http") else "preceded by")
                support.append(edge(hp["from_obs"], t_f, role, hp.get("reason") or ""))
            support.append(edge(oid, t_run, "execution", "ran"))
            add("execution", "shown", summ, support, [])

    # competing explanations, with the engine's own decision; contradictions are stored once and referenced by id
    contra_records: list[dict] = []
    contra_by_key: dict[tuple[str, tuple[str, ...]], str] = {}

    def contra_id(text: str, eps=()) -> str:
        ep_list = [str(e) for e in (eps or ()) if e]
        key = (text, tuple(ep_list))
        cid = contra_by_key.get(key)
        if cid is None:
            cid = f"X{len(contra_records) + 1}"
            contra_by_key[key] = cid
            contra_records.append({"id": cid, "text": text, "episodes": ep_list})
        return cid

    exps = [x for x in ((beh or {}).get("explanations") or ()) if x.get("kind") in ("compromise", "benign")]

    def sup(x, role, reason):
        return [edge(s, landing.get(s, _first_t(obs[s])), role, reason) for s in _json_list(x, "supporting_obs")
                if s in obs]
    for x in exps:
        mine = [e for e in sup(x, "support", str(x.get("confidence_reason") or "")) if e]
        # a contradiction the engine scoped to its own observations opposes on exactly those; one it keeps none
        # for is stated as it is, with no witness, never another explanation's observations in its place
        contra = _json_list(x, "contradictions")
        try:
            meta_x = json.loads(x.get("meta_json") or "{}")
        except (TypeError, ValueError, AttributeError):
            meta_x = {}
        scoped = x.get("contradiction_obs") or (meta_x.get("contradiction_obs") if isinstance(meta_x, dict) else None) or []
        scoped_eps = x.get("contradiction_eps") or (meta_x.get("contradiction_eps") if isinstance(meta_x, dict) else None) or []
        against, stated = [], []
        for i, text in enumerate(contra):
            ids = [str(s) for s in (scoped[i] if i < len(scoped) else ()) if str(s) in obs]
            eps_i = scoped_eps[i] if i < len(scoped_eps) else ()
            cid = contra_id(text, eps_i)
            edges = [edge(s, landing.get(s, _first_t(obs[s])), "contradicts", "", contradiction=cid) for s in ids]
            if any(edges):
                against += edges
            else:
                stated.append(cid)
        if not mine and not contra:
            continue                        # nothing either way: nothing to claim
        status = _VERDICT.get(str(x.get("verdict") or ""), "possible")
        add("verdict", status, str(x.get("title") or x.get("kind")), mine, against, exp=str(x.get("exp_id") or ""),
            contradictions=stated)

    # one claim per thing said: the same request or execution merges its witnesses
    merged, by = [], {}
    for c in claims:
        k = (c["kind"], c["status"], c["text"]) if c["kind"] in ("request", "execution") else None
        if k is None or k not in by:
            if k is not None:
                by[k] = (c, {e["w"] for e in c["support"]})
            merged.append(c)
            continue
        m, have = by[k]
        for e in c["support"]:
            if e["w"] not in have:
                have.add(e["w"])
                m["support"].append(e)
    for i, c in enumerate(merged, 1):
        c["id"] = f"C{i}"
    return {"claims": merged, "witnesses": witnesses, "contradictions": contra_records}


XREF_COLS = ["claim", "kind", "status", "claim text", "relation", "ref", "observation", "source", "time (UTC)",
             "episodes", "proof or state", "why"]


def _utc(t):
    from datetime import datetime, timezone
    try:
        return datetime.fromtimestamp(float(t), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def xref(claims, witnesses, gaps=(), contradictions=()):
    """E(h): one row per claim and each thing that bears on it (XREF_COLS): the witnesses that support or oppose it,
    a contradiction stated with no witness of its own, and the gaps whose evidence would settle it. The same W#/G#
    ids as the canvas, timeline and report, so the workbook and the PDF cite the same evidence."""
    wm = {w["id"]: w for w in witnesses or ()}
    gm = {g["id"]: g for g in gaps or ()}
    cm = {x["id"]: x for x in (contradictions or ()) if isinstance(x, dict) and x.get("id")}

    def _resolve_contra(val):
        if isinstance(val, str) and val in cm:
            return str(cm[val].get("text") or val)
        return str(val or "")

    for c in claims or ():
        head = [c.get("id") or "", c.get("kind") or "", c.get("status") or "", c.get("text") or ""]
        for rel, edges in (("supports", c.get("support")), ("opposes", c.get("oppose"))):
            for e in edges or ():
                w = wm.get(e.get("w"))
                if w is None:
                    continue
                why = e.get("reason") or _resolve_contra(e.get("contradiction")) or e.get("role") or ""
                yield head + [rel, w["id"], w.get("obs") or "", w.get("source") or "", _utc(w.get("t")),
                              ", ".join(w.get("eps") or ()), w.get("proof") or "", why]
        for item in c.get("contradictions") or ():
            yield head + ["opposes", "", "", "", "", "", "stated, no observation of its own", _resolve_contra(item)]
        for gid in c.get("gaps") or ():
            g = gm.get(gid)
            if g is None:
                continue
            a, b = (list(g.get("window") or ()) + [None, None])[:2]
            yield head + ["would settle", gid, "", g.get("source") or "",
                          _utc(a) + (" to " + _utc(b) if b is not None and b != a else ""), "", g.get("state") or "",
                          "; ".join(x for x in (g.get("need"), g.get("cost")) if x)]
