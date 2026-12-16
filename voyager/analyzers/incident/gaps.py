"""Stage E (g): missing evidence, made actionable.

For each claim the report leaves undecided, the evidence that could decide it: what observation (and field) is
needed, of which entity, from which source, over which window, why it is missing and what getting it would cost.
States are told apart: a source profiled but never pulled, an export that failed or was cut short, a window before
the data a source holds, a field the parser does not give, no source of that kind at all, and pulled evidence that
holds nothing (a real negative, kept so the reader sees it was looked for).

Ranked by the decision a gap could change (the claim's weight, then how much the state can still change), never
by event volume: a rare source that decides a use claim outranks a busy one that decides little. Nothing here pulls
anything: a gap names its scope (source and window), so a later pull of that scope closes that gap and no other.
`counts` gives only states and field categories, no names, for parser prioritisation."""

_KIND = {"use": 3, "execution": 2, "request": 1}
_STATE = {"not pulled": 4, "failed or cut short": 4, "field missing": 3, "no source": 2,
          "before the source's data": 1, "nothing found": 0}
_OPEN = ("not shown", "possible", "not examined")
_SLACK = 3600                               # an hourly series point covers its hour


def _state(s, t0, export_status):
    """The state of one source for evidence from t0 on."""
    if not s.get("pulled"):
        return "not pulled"
    if export_status in ("failed", "incomplete"):
        return "failed or cut short"
    if s.get("t0") is not None and float(s["t0"]) > t0 + _SLACK:
        return "before the source's data"
    return "nothing found"


def _cost(state, source):
    return {"not pulled": f"pull {source} for this window",
            "failed or cut short": "re-run the export windows that failed or were cut short",
            "before the source's data": f"{source} holds no data that old: none to get",
            "nothing found": "none: what was pulled holds none",
            "no source": "add a source that records it"}.get(state, "")


def build(claims, witnesses, observations, *, sources, export_status="complete", period=(None, None)):
    """[gap] ranked, each {id, claims, need, field, entity, source, window, state, cost, value}; each claim gets
    `gaps` (its gap ids). `sources`: {name: {pulled, auth, t0, t1, events}}, from the profile series (what the
    source holds) and the pulls."""
    wm = {w["id"]: w for w in witnesses or ()}
    obs = observations or {}
    end = period[1] if period and period[1] is not None else None
    auth = sorted(n for n, s in (sources or {}).items() if s.get("auth"))
    out = []

    def gap(c, need, field, entity, source, t0, t1, state):
        if state == "before the source's data":     # only the stretch before what the source holds
            t1 = float(sources[source]["t0"])
        out.append({"claims": [c["id"]], "need": need, "field": field, "entity": entity, "source": source,
                    "window": [t0, t1], "state": state, "cost": _cost(state, source),
                    "value": _KIND.get(c["kind"], 0) * 10 + _STATE[state]})

    for c in claims or ():
        c["gaps"] = []
        if c.get("status") not in _OPEN or c.get("kind") not in _KIND:
            continue
        first = next((wm.get(e["w"]) for e in c.get("support") or () if wm.get(e["w"])), None)
        if first is None:
            continue
        t, o = float(first["t"]), obs.get(first.get("obs")) or {}
        who = str(o.get("target_val") or "")
        n0 = len(out)
        if c["kind"] == "use":
            if c["status"] == "not examined" or not who:
                gap(c, "the account this credential belongs to", "account name", "", first.get("source") or "",
                    t, t, "field missing")
            elif c["status"] == "possible":
                srcs = sorted({wm[e["w"]].get("source") or "" for e in c["support"]
                               if e.get("role") == "account logon" and e["w"] in wm})
                gap(c, f"where the logons of {who} came from, to tell its owner from someone else",
                    "logon origin", who, ", ".join(srcs), t, end, "field missing")
            elif not auth:
                gap(c, f"a logon of {who} after the exposure", "logon", who, "", t, end, "no source")
            else:
                for n in auth:
                    gap(c, f"a logon of {who} after the exposure", "logon", who, n, t, end,
                        _state(sources[n], t, export_status))
        else:
            # an effect of a request, or what led to an execution: any other source may hold it
            others = sorted(n for n in sources or () if n != first.get("source"))
            for n in others:
                st = _state(sources[n], t, export_status)
                if st != "nothing found":
                    gap(c, f"an effect of this on {who or 'its target'}", "effect", who, n, t, end, st)
            if len(out) == n0:
                gap(c, f"an effect of this on {who or 'its target'}", "effect", who, "", t, end, "nothing found")
        c["gaps"] = list(range(n0, len(out)))

    order = sorted(range(len(out)), key=lambda i: (-out[i]["value"], out[i]["claims"][0], out[i]["source"]))
    ids = {i: f"G{k}" for k, i in enumerate(order, 1)}
    for c in claims or ():
        c["gaps"] = [ids[i] for i in c.get("gaps") or ()]
    ranked = []
    for i in order:
        out[i]["id"] = ids[i]
        ranked.append(out[i])
    return ranked


def counts(gaps):
    """[{state, field, n}]: how many gaps of each state and field category, with no names or sources."""
    tally = {}
    for g in gaps or ():
        k = (g["state"], g["field"])
        tally[k] = tally.get(k, 0) + 1
    return [{"state": s, "field": f, "n": n}
            for (s, f), n in sorted(tally.items(), key=lambda x: (-_STATE[x[0][0]], x[0][1]))]
