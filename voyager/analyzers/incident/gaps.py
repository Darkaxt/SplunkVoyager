"""Stage E (g): missing evidence, made actionable.

For each claim the report leaves undecided, the evidence that could decide it: what observation (and field) is
needed, of which entity, from which source, over which window, why it is missing and what getting it would cost.

A state rests only on what the searches record: which key entity was searched over which range, the hours each
source held its events (the stage-1 counts) and which sources were pulled. So, per source and stretch of the needed
window:

- "not searched": the entity was never searched, or not over this stretch (nothing is known of it there);
- "not pulled": the source held the entity's events there, they were never pulled;
- "failed or cut short": the export failed or was cut short (an aggregate: every searched stretch shares it);
- "field missing": the evidence is there, its parser does not give the field that decides it;
- "no source": no source of that kind was read at all;
- "nothing found": searched, and either the source held none of the entity's events there or what was pulled holds
  nothing that decides it (a checked negative, kept so the reader sees it was looked for).

What a source still keeps is not known here (the counts show matches, not retention), so a stretch is never said to
be past a source's data. Ranked by the decision a gap could change (the claim's weight, then how much its state can
still change), never by event volume. Nothing here pulls anything: a gap names its scope (entity, source, window), so
a later search of that scope closes that gap and no other. `counts` gives only states and field categories."""

_KIND = {"use": 3, "execution": 2, "request": 1}
_STATE = {"not searched": 4, "not pulled": 4, "failed or cut short": 4, "field missing": 3, "no source": 2,
          "nothing found": 0}
_OPEN = ("not shown", "possible", "not examined")
_FAILED = ("failed", "incomplete")
HOUR = 3600


def _norm(v):
    """An account as searched and as logged alike: case, a DOMAIN\\ prefix and an @domain suffix aside."""
    v = str(v or "").strip().lower()
    return v.rsplit("\\", 1)[-1].split("@", 1)[0]


def _merge(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _cost(state, source, entity, field):
    return {"not searched": f"search {entity or 'it'} over this window",
            "not pulled": f"pull {source} for this window",
            "failed or cut short": "re-run the export windows that failed or were cut short",
            "field missing": (f"a parser of {source} that gives the {field}" if source
                              else f"a source that records the {field}"),
            "nothing found": "none: searched, none there",
            "no source": "add a source that records it"}[state]


def _stretches(entity, source, t0, t1, scopes, failed):
    """[(state, a, b)] of one source over the needed window [t0, t1], from the searches of `entity`."""
    mine = [s for s in scopes if entity and _norm(s.get("value")) == _norm(entity)]
    covered = _merge([[max(t0, float(a)), min(t1, float(b))] for s in mine for a, b in s.get("ranges") or ()
                      if a is not None and b is not None and float(a) < t1 and float(b) > t0])
    out, at = [], t0
    for a, b in covered:
        if a > at:
            out.append(("not searched", at, a))
        held = sorted({float(h) for s in mine for h in (s.get("hours") or {}).get(source) or ()
                       if float(h) + HOUR > a and float(h) < b})
        pulled = any(source in (s.get("pulled") or ()) and any(
            float(h) + HOUR > a and float(h) < b for h in (s.get("hours") or {}).get(source) or ()) for s in mine)
        if failed:
            out.append(("failed or cut short", a, b))
        elif held and not pulled:
            out.append(("not pulled", max(a, held[0]), min(b, held[-1] + HOUR)))
        else:
            out.append(("nothing found", a, b))
        at = b
    if at < t1 or not out:
        out.append(("not searched", at, t1))
    return out


def build(claims, witnesses, observations, *, sources, searched=(), export_status="complete", period=(None, None)):
    """[gap] ranked, each {id, claims, need, field, entity, source, window, state, cost, value}; each claim gets
    `gaps` (its gap ids, in rank order). `sources`: {name: {auth}}, every source read or holding a logon;
    `searched`: [{value, ranges: [[t0, t1]], hours: {source: [hour]}, pulled: [source]}], one per search of a key
    entity."""
    wm = {w["id"]: w for w in witnesses or ()}
    obs = observations or {}
    scopes = list(searched or ())
    ends = [float(b) for s in scopes for _a, b in s.get("ranges") or () if b is not None]
    if period and period[1] is not None:
        ends.append(float(period[1]))
    failed = export_status in _FAILED
    auth = sorted(n for n, s in (sources or {}).items() if s.get("auth"))
    out = []

    def gap(c, need, field, entity, source, t0, t1, state):
        out.append({"claims": [c["id"]], "need": need, "field": field, "entity": entity, "source": source,
                    "window": [t0, t1], "state": state, "cost": _cost(state, source, entity, field),
                    "value": _KIND.get(c["kind"], 0) * 10 + _STATE[state]})

    def over(c, need, field, entity, source, t, end):
        for st, a, b in _stretches(entity, source, t, end, scopes, failed):
            gap(c, need, field, entity, source, a, b, st)

    for c in claims or ():
        c["gaps"] = []
        if c.get("status") not in _OPEN or c.get("kind") not in _KIND:
            continue
        first = next((wm.get(e["w"]) for e in c.get("support") or () if wm.get(e["w"])), None)
        if first is None:
            continue
        t, o = float(first["t"]), obs.get(first.get("obs")) or {}
        end = max([t] + ends)
        who = str(o.get("target_val") or "")
        own = first.get("source") or ""
        n0 = len(out)
        if c["kind"] == "use":
            logons = sorted({wm[e["w"]].get("source") or "" for e in c.get("support") or ()
                             if e.get("role") == "account logon" and e["w"] in wm})
            if c["status"] == "not examined" or not who:
                gap(c, "the account this credential belongs to", "account name", "", own, t, t, "field missing")
            elif c["status"] == "possible" and logons:
                # a logon of the account is there; where it came from tells its owner from someone else
                gap(c, f"where the logons of {who} came from, to tell its owner from someone else",
                    "logon origin", who, ", ".join(logons), t, end, "field missing")
            elif not auth:
                gap(c, f"a logon of {who} after the exposure", "logon", who, "", t, end, "no source")
            else:
                for n in auth:
                    over(c, f"a logon of {who} after the exposure", "logon", who, n, t, end)
        else:
            # an effect of a request, or what led to an execution: any other source may hold it (its own if alone)
            need = f"an effect of this on {who or 'its target'}"
            if not who:
                gap(c, need, "target", "", own, t, t, "field missing")
            else:
                for n in sorted(n for n in sources or () if n != own) or [own]:
                    over(c, need, "effect", who, n, t, end)
        c["gaps"] = list(range(n0, len(out)))

    order = sorted(range(len(out)), key=lambda i: (-out[i]["value"], out[i]["claims"][0], out[i]["source"],
                                                   out[i]["window"][0]))
    rank = {i: k for k, i in enumerate(order)}
    ids = {i: f"G{k}" for k, i in enumerate(order, 1)}
    for c in claims or ():
        c["gaps"] = [ids[i] for i in sorted(c.get("gaps") or (), key=rank.__getitem__)]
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
