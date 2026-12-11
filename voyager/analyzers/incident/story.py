"""Z (owner, 2026-12-11): forest to tree. The most likely scenario, built from the onsets of the key entities (the
moments their behaviour changes: a source that never held them, a return after a silence, a spike) and linked only
through shared entities other than the key entities. Pattern detections sit in the onset whose window holds them;
what began before the first onset is the baseline, unless it shares an entity with an onset. Time order alone links
nothing.

Generic: no wording of a particular source or attack. Reads only the report's model (build) and the windows'
contents (window.contents): nothing per event is held here."""
ONSET_RULES = ("timeline.new", "timeline.back", "timeline.busy", "timeline.spike", "timeline.volume")


def _key(typ, v):
    return (typ, str(v).lower())


def _step_ents(s, keys):
    out = {_key(typ, v): str(v) for (typ, v) in s["ents"] if str(v).lower() not in keys}
    for h in s["hosts"]:
        if str(h).lower() not in keys:
            out.setdefault(_key("host", h), str(h))
    return out


def _onset_what(f):
    if f["rule"] == "timeline.new":
        return "first events of the key entities in this source" + (
            ", with a spike" if "spike" in f["title"].lower() else "")
    return {"timeline.back": "the key entities back in this source after a silence",
            "timeline.busy": "a busy window of the key entities in this source",
            "timeline.volume": "a volume spike in this source"}.get(f["rule"], "a spike of the key entities' events "
                                                                                 "in this source")


def build(res, model, keys):
    """{"items", "baseline", "first"}. Items in time order, each {"n", "t", "source", "kind" ("onset" | "step"),
    "obj" (the window or step), "what", "ents" {(typ, lower): shown}, "notes" {ent: note}, "drivers", "inside" (the
    steps in an onset's window), "link" {"to": item, "via": [ent]} or None, "led" (the later items linked to it)}.
    keys: the key entities (lower case), never a link."""
    keys = {str(k).lower() for k in keys}
    cont = res.get("windows") or {}
    onsets = [w for w in model["context"] + [s for s in model["steps"] if s["f"]["rule"] == "timeline.volume"]
              if w["f"]["rule"] in ONSET_RULES and w["f"]["t0"] is not None]
    items = []
    for w in onsets:
        vals = [v for v in ((cont.get(w["f"]["id"]) or {}).get("values") or [])
                if str(v["value"]).lower() not in keys]
        items.append({"t": w["f"]["t0"], "t1": w["f"]["t1"] or w["f"]["t0"], "source": w["f"]["source"],
                      "kind": "onset", "obj": w, "what": _onset_what(w["f"]),
                      "ents": {_key(v["typ"], v["value"]): str(v["value"]) for v in vals},
                      "notes": {_key(v["typ"], v["value"]): ", ".join(
                          x for x, on in (("first seen here", v["new"]), ("driver", v["driver"])) if on)
                          for v in vals},
                      "drivers": {_key(v["typ"], v["value"]) for v in vals if v["driver"]}, "inside": []})
    first = min((i["t"] for i in items), default=None)
    onset_ents = set().union(*(i["ents"] for i in items)) if items else set()
    baseline = []
    for s in model["steps"]:
        f = s["f"]
        if f["rule"] == "timeline.volume" or f["t0"] is None:
            continue
        ents = _step_ents(s, keys)
        home = next((i for i in items if i["kind"] == "onset" and i["source"] == f["source"]
                     and i["t"] <= f["t0"] <= i["t1"]), None)
        if home is not None:                       # Z4: in the onset whose window holds it
            home["inside"].append(s)
            for k, v in ents.items():
                home["ents"].setdefault(k, v)
            continue
        if first is not None and f["t0"] < first and not (set(ents) & onset_ents):
            baseline.append(s)                     # Z4: began before the first change and shares nothing with it
            continue
        items.append({"t": f["t0"], "t1": f["t1"] or f["t0"], "source": f["source"], "kind": "step", "obj": s,
                      "what": f["title"], "ents": ents, "notes": {}, "drivers": set(), "inside": []})
    items.sort(key=lambda i: (i["t"], i["kind"] != "onset", i["source"]))

    # Z5: a link names a shared entity; the most specific one (held by the fewest items) decides
    spread = {}
    for i in items:
        for k in i["ents"]:
            spread[k] = spread.get(k, 0) + 1
    for n, i in enumerate(items, 1):
        i["n"], i["link"], i["led"] = n, None, []
    for j, i in enumerate(items):
        best = None
        for e in reversed(items[:j]):
            shared = sorted(set(i["ents"]) & set(e["ents"]), key=lambda k: (spread[k], k))
            if shared and (best is None or spread[shared[0]] < spread[best[1][0]]):
                best = (e, shared)
        if best is not None:
            i["link"] = {"to": best[0], "via": best[1]}
            best[0]["led"].append(i)
    return {"items": items, "baseline": baseline, "first": first}


def item_parts(i, ref, code=str):
    """(what, with, link) texts of an item's line. ref(step) names a step, code(value) formats a value. The entities
    named are the ones that link (to earlier or later items) and the window's drivers; the rest are in the
    workbook."""
    what = i["what"]
    if i["kind"] == "step":
        what += f" ({ref(i['obj'])})"
    elif i["inside"]:
        what += "; detections in it: " + ", ".join(f"{s['f']['title']} ({ref(s)})" for s in i["inside"])
    named = set(i["drivers"])
    if i["link"]:
        named.update(i["link"]["via"])
    for o in i["led"]:
        named.update(set(o["ents"]) & set(i["ents"]))
    ents = ", ".join(f"{code(i['ents'][k])} ({k[0]}" + (f", {i['notes'][k]}" if i["notes"].get(k) else "") + ")"
                     for k in sorted(named))
    if i["link"]:
        via = ", ".join(code(i["link"]["to"]["ents"][k]) for k in i["link"]["via"])
        link = f"follows item {i['link']['to']['n']} through {via} (shown: a shared entity)"
    elif i["led"]:
        later = [o["n"] for o in i["led"]]
        link = ("the earliest item of its chain: " + (f"item {later[0]} shares" if len(later) == 1 else
                "items " + ", ".join(map(str, later)) + " share") + " an entity with it (shown)")
    else:
        link = "no shared entity with any other item: placed by time only (inferred)"
    return what, ents, link


def baseline_text(st, ref, when):
    """One line: what began before the first change and shares no entity with it (Z4)."""
    if not st["baseline"]:
        return None
    parts = [f"{s['f']['source']}: {s['f']['title']} ({ref(s)}, {s['f']['count']:,} events from {when(s['f']['t0'])} "
             f"to {when(s['f']['t1'])})" for s in st["baseline"]]
    return (f"Baseline, present before the first change ({when(st['first'])}) and sharing no entity with what "
            f"follows: " + "; ".join(parts) + ".")


def lines(st, ref, when, code=str):
    """The numbered lines (without the numbers) of the scenario, then the baseline line or None."""
    out = []
    for i in st["items"]:
        what, ents, link = item_parts(i, ref, code)
        out.append(f"{when(i['t'])} · {i['source']}: {what}" + (f"; with {ents}" if ents else "") + f"; {link}.")
    return out, baseline_text(st, ref, when)
