"""Stage E (g): missing evidence, made actionable.

For each claim the report leaves undecided, the evidence that could decide it: what observation (and field) is
needed, of which entity, from which source, over which window, why it is missing and what getting it would cost.

A state rests only on what the searches record, one finished search (or backfill slice) at a time: which key entity
it searched over which range and which sources (its base search), the hours each source held its events (the stage-1
counts) and which sources it pulled. Each slice is classified on its own before equal states are joined. So, per
source and stretch of the needed window:

- "not searched": the entity was never searched, not over this stretch, or not in this source (a narrower base
  search, or one that cannot be read); a slice that did not finish covers nothing;
- "not pulled": the source held the entity's events in these hours, that slice never pulled them;
- "failed or cut short": the export failed or was cut short (an aggregate: every searched stretch shares it);
- "field missing": the evidence is there, its parser does not give the field that decides it;
- "no source": no source of that kind was read at all;
- "nothing found": searched, and either the source held none of the entity's events there or what was pulled holds
  nothing that decides it (a checked negative, kept so the reader sees it was looked for).

What a source still keeps is not known here (the counts show matches, not retention), so a stretch is never said to
be past a source's data. Ranked by the decision a gap could change (the claim's weight, then how much its state can
still change), never by event volume. Nothing here pulls anything: a gap names its scope (entity, source, window), so
a later search of that scope closes that gap and no other. `counts` gives only states and field categories."""

import fnmatch

_KIND = {"use": 3, "execution": 2, "request": 1}
_STATE = {"not searched": 4, "not pulled": 4, "failed or cut short": 4, "field missing": 3, "no source": 2,
          "nothing found": 0}
_OPEN = ("not shown", "possible", "not examined")
_FAILED = ("failed", "incomplete")
HOUR = 3600


def _ident(v):
    """(name, realm) of an account, any case: DOMAIN\\name and name@realm keep their realm, a bare name has None."""
    v = str(v or "").strip().lower()
    if "\\" in v:
        realm, name = v.rsplit("\\", 1)
        return name, realm + "\\"
    if "@" in v:
        name, realm = v.split("@", 1)
        return name, "@" + realm
    return v, None


def covers(searched_value, entity):
    """A search of `searched_value` finds `entity`: the same account, or a bare name (its term matches every
    qualified form of it); a qualified search finds only that form, never the same name in another realm."""
    s, e = _ident(searched_value), _ident(entity)
    return bool(s[0]) and s[0] == e[0] and (s[1] is None or s[1] == e[1])


def in_scope(scope, source):
    """A slice's base search reached `source` ("index · sourcetype"): scope {} is every source, None unknown (never
    assumed), else {index: [pattern], sourcetype: [pattern]}, each pattern required (the search's implicit AND)."""
    if scope is None:
        return False
    idx, _, st = str(source).partition(" · ")
    have = {"index": idx.lower(), "sourcetype": st.lower()} if st else {"index": None, "sourcetype": idx.lower()}
    for key, pats in scope.items():
        if have.get(key) is None or not all(fnmatch.fnmatchcase(have[key], p) for p in pats):
            return False
    return True


def _cost(state, source, entity, field):
    return {"not searched": f"search {entity or 'it'} over this window",
            "not pulled": f"pull {source} for this window",
            "failed or cut short": "re-run the export windows that failed or were cut short",
            "field missing": (f"a parser of {source} that gives the {field}" if source
                              else f"a source that records the {field}"),
            "nothing found": "none: searched, none there",
            "no source": "add a source that records it"}[state]


def _slice(s, source, a, b, failed):
    """[(state, a, b)] of one source over [a, b] within one finished slice `s`, from that slice's own counts."""
    held = sorted({float(h) for h in (s.get("hours") or {}).get(source) or () if float(h) + HOUR > a and float(h) <= b})
    if failed:
        return [("failed or cut short", a, b)]
    if not held:
        return [("nothing found" if in_scope(s.get("scope"), source) else "not searched", a, b)]
    if source in (s.get("pulled") or ()):
        return [("nothing found", a, b)]
    out, at, run = [], a, None                       # each run of held hours unpulled, the hours between checked
    for h in held + [None]:
        if run is not None and (h is None or h > run[1]):
            lo, hi = max(at, run[0]), min(b, run[1])
            if lo > at:
                out.append(("nothing found", at, lo))
            out.append(("not pulled", lo, hi))
            at, run = hi, None
        if h is not None:
            run = [h, h + HOUR] if run is None else [run[0], h + HOUR]
    if at < b:
        out.append(("nothing found", at, b))
    return out


def _stretches(entity, source, t0, t1, scopes, failed):
    """[(state, a, b)] of one source over the needed window [t0, t1], from the finished slices searching `entity`:
    each slice classified on its own, the rest "not searched", equal neighbours joined."""
    mine = []
    for s in scopes:
        r = s.get("range") or ()
        if not entity or len(r) != 2 or None in r or not covers(s.get("value"), entity):
            continue
        a, b = float(r[0]), float(r[1])
        if (a < t1 and b > t0) or (t0 == t1 and a <= t0 < b):
            mine.append((max(t0, a), min(t1, b), s))
    pieces, at = [], t0
    for a, b, s in sorted(mine, key=lambda x: x[0]):
        a = max(a, at)
        if b < a or (b == a and pieces):
            continue
        if a > at:
            pieces.append(("not searched", at, a))
        pieces.extend(_slice(s, source, a, b, failed))
        at = b
    if at < t1 or not pieces:
        pieces.append(("not searched", at, t1))
    out = []
    for st, a, b in pieces:
        if out and out[-1][0] == st and out[-1][2] == a:
            out[-1] = (st, out[-1][1], b)
        else:
            out.append((st, a, b))
    return out


def build(claims, witnesses, observations, *, sources, searched=(), export_status="complete", period=(None, None)):
    """[gap] ranked, each {id, claims, need, field, entity, source, window, state, cost, value}; each claim gets
    `gaps` (its gap ids, in rank order). `sources`: {name: {auth}}, every source read or holding a logon;
    `searched`: [{value, range: [t0, t1], hours: {source: [hour]}, pulled: [source], scope}], one per finished search
    or backfill slice of a key entity (scope: see `in_scope`)."""
    wm = {w["id"]: w for w in witnesses or ()}
    obs = observations or {}
    scopes = list(searched or ())
    ends = [float(s["range"][1]) for s in scopes if len(s.get("range") or ()) == 2 and s["range"][1] is not None]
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
