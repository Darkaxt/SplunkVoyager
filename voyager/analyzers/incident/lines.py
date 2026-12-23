"""An episode said in one line (the scenario, the lists) and the inline references it carries: episode and credential
ids as links, the entities that link it, what confirms it."""
from voyager.analyzers.incident.evidence import mask
from voyager.analyzers.incident.fmt import _natural, _plural, when


def _linking_ents(e):
    """The entities that actually link episode e to other episodes (link, also, led, corr)."""
    out = set()
    for lk in ([e["link"]] if e.get("link") else []) + list(e.get("also") or ()):
        if lk and lk.get("via"):
            out.add(lk["via"][0])
    for o in (e.get("led") or ()):
        for lk in ([o["link"]] if o.get("link") else []) + list(o.get("also") or ()):
            if lk and lk.get("to") is e and lk.get("via"):
                out.add(lk["via"][0])
    for _, k in (e.get("corr") or ()):
        out.add(k)
    return out


_KIND_PLURAL = {"ip": "IPs", "url": "URLs", "domain": "domains", "host": "hosts",
                "account": "accounts", "email": "emails", "file": "files"}


def _kind_counts_text(keys):
    """Summarise a collection of (typ, low) entity keys by kind with counts (no numeric top-N caps)."""
    by = {}
    for typ, _ in keys:
        by[typ] = by.get(typ, 0) + 1
    parts = []
    for typ, n in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])):
        lbl = _KIND_PLURAL.get(typ, f"{typ}s") if n != 1 else (typ.upper() if typ in ("ip", "url") else typ)
        parts.append(f"{n:,} {lbl}")
    return ", ".join(parts)


def _ent_text(e, keys):
    """Render episode entities inline: when an episode has many driver entities (>5), name only the shared/linking
    entities and summarise the remaining non-linking drivers by kind with counts."""
    keys = [k for k in sorted(keys) if k in e["ents"]]
    if not keys:
        return ""
    drivers = e.get("drivers") or set()
    if len(drivers) > 5:
        linking = _linking_ents(e)
        named_keys = [k for k in keys if k in linking]
        rest_drivers = [k for k in keys if k not in linking]
        parts = [f"{mask(e['ents'][k])} ({k[0]}" + (f", {e['notes'][k]}" if e["notes"].get(k) else "") + ")"
                 for k in named_keys]
        if rest_drivers:
            summary_s = f"{_kind_counts_text(rest_drivers)} as window drivers"
            parts.append(f"plus {summary_s}" if parts else summary_s)
        return ", ".join(parts)
    return ", ".join(f"{mask(e['ents'][k])} ({k[0]}" + (f", {e['notes'][k]}" if e["notes"].get(k) else "") + ")"
                     for k in keys)


def _by_verdict(creds):
    """{verdict: how many of these credentials have it}, in first-seen order."""
    by_v = {}
    for r in creds:
        v = str(r.get("verdict") or "other")
        by_v[v] = by_v.get(v, 0) + 1
    return by_v


def _cred_refs_inline(cred_list):
    """Render credential references for an episode line/card: list up to 3 directly, otherwise summarise as a
    range/count pointing to the Credentials found table (never dump hundreds of K-tags inline)."""
    ordered = sorted(cred_list, key=lambda r: _natural(r.get("n") or ""))
    if not ordered:
        return []
    clear_c = [r for r in ordered if r.get("verdict") == "in clear"]
    non_clear = [r for r in ordered if r.get("verdict") != "in clear"]
    if len(ordered) <= 3:
        return _id_links([(r["n"], "") for r in ordered], cred=True)
    first_n, last_n = ordered[0]["n"], ordered[-1]["n"]
    bits = []
    if clear_c:
        bits.append(f"{len(clear_c):,} in clear")
    if non_clear:
        bits.append(", ".join(f"{n:,} {v}" for v, n in sorted(_by_verdict(non_clear).items(),
                                                             key=lambda kv: (-kv[1], kv[0]))))
    detail = f": {', '.join(bits)}" if bits else ""
    return [f"{len(ordered):,} (", _ref(first_n, cred=True), "–", _ref(last_n, cred=True),
            f"{detail}; see Credentials found)"]


def _named(e):
    """The entities an episode's line names: its change's drivers, the most specific one it follows through, and
    the most specific one each later episode follows it through; every other one is in its card and the workbook."""
    named = set(e["drivers"])
    for lk in ([e["link"]] if e["link"] else []) + e["also"]:
        named.add(lk["via"][0])
    for o in e["led"]:                           # the entity each later episode follows it through
        for lk in ([o["link"]] if o["link"] else []) + o["also"]:
            if lk["to"] is e:
                named.add(lk["via"][0])
    return named


def _via(o, e):
    """The entity later episode o follows e through (its link, or the extra link of an episode left alone)."""
    return next(lk["via"][0] for lk in ([o["link"]] if o["link"] else []) + o["also"] if lk["to"] is e)


def _ep_short(e):
    """"E4, Credential in clear in web · access at T, with x (ip)"."""
    ents = _ent_text(e, _named(e))
    return (f"{e['n']}, {mask(e['what'])} in {e['source']} at {when(e['t'])}" + (f", with {ents}" if ents else ""))


# ---------------------------------------------------------------- the report's four levels (spec R7)
def _refs(eps):
    out = []
    for i, n in enumerate(dict.fromkeys(eps)):
        out += ([", "] if i else []) + [("a", f"#{n}", n)]
    return out


def _confirms(e):
    """The episodes of other sources sharing an entity with e in time, once each, but for the one it follows (its
    link names the entity)."""
    linked = ({id(e["link"]["to"])} if e["link"] else set()) | {id(lk["to"]) for lk in e["also"]}
    return [ok for i, ok in dict((id(o), (o, k)) for o, k in e["corr"]).items() if i not in linked]


def _corroboration(e):
    """The episodes of other sources holding one of e's entities in time, one phrase per entity: the one, or how many.
    They share the entity, whatever either is (an entity and a time do not show that both saw the same fact, so
    nothing here is told as confirmation)."""
    by = {}
    for o, k in _confirms(e):
        by.setdefault(mask(o["ents"][k]), []).append(o)
    return [[f"shares {v} with ", _ref(eps[0]["n"]), f" in {eps[0]['source']}"] if len(eps) == 1 else
            [f"{v} is also in {len(eps):,} episodes of {_plural(len({o['source'] for o in eps}), 'other source')}"]
            for v, eps in by.items()]


def _ref(n, cred=False):
    return ("a", f"#cred-{n}" if cred else f"#{n}", n)


def _id_links(items, cred=False):
    """Inlines: the ids (with what follows each) as links, comma separated."""
    out = []
    for i, (n, after) in enumerate(items):
        out += ([", "] if i else []) + [_ref(n, cred)] + ([after] if after else [])
    return out


def _line(e, inside=True, tail="", ctx_note=""):
    """An episode in one line (the scenario, the lists) as a list item carrying its episode: id, time, source, what,
    the detections in it, its credentials, the key entity's role, the entities that link it, how it is linked and
    what confirms it; every episode and credential id a link (level 1 is clickable like the table and the cards)."""
    from voyager.analyzers.incident import episodes, relevance, story
    out = [_ref(e["n"]), f" · {when(e['t'])} · {e['source']}: {mask(e['what'])}"]
    steps = [s for s in episodes.steps_of(e) if s is not e["obj"]]
    if inside and steps:
        out.append("; detections in it: " + ", ".join(relevance.titles(steps)))
    if e["creds"]:
        out += ["; credentials "] + _cred_refs_inline(e["creds"])
    rl = story.roles_text(e)
    if rl:
        out.append(f"; {rl}")
    ents = _ent_text(e, _named(e))
    if ents:
        out.append(f"; with {ents}")
    if e["link"]:                                # in time order (episodes.sequence): follows only what ended before
        to = e["link"]["to"]
        shown = mask(to['ents'][e['link']['via'][0]])
        out += (["; overlapping windows with ", _ref(to["n"]), f", linked by {shown}"]
                if episodes.sequence(to, e) == "overlapping" else ["; follows ", _ref(to["n"]), f", shown via {shown}"])
    elif e["led"]:                               # what follows it, through what (each episode's line says once)
        later = [o for o in e["led"] if episodes.sequence(e, o) != "overlapping"]
        over = [o for o in e["led"] if episodes.sequence(e, o) == "overlapping"]
        if later:
            out += ["; followed by "] + _id_links([(o["n"], f" via {mask(e['ents'][_via(o, e)])}") for o in later])
        if over:
            out += ["; overlapping windows with "] + _id_links([(o["n"], f", linked by {mask(e['ents'][_via(o, e)])}")
                                                                for o in over])
    for told in _corroboration(e):
        out += ["; "] + told
    if ctx_note:
        out.append(f"; {ctx_note}")
    return (out + [tail + "."], [], {"data-ep": e["n"]})
