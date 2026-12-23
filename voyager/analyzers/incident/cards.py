"""Level 3 of the report: one card per episode (why it stood out, its link, credentials, drivers, the kinds of its
events, the detections in it and their evidence)."""
import bisect
import re

from voyager.analyzers.incident.evidence import _hider, mask
from voyager.analyzers.incident.fmt import (_amount, _clip, _ep_amount, _hosts_of, _natural, _plural, _range,
                                            _sev_word, fresh_counts, gap, when)
from voyager.analyzers.incident.lines import (_by_verdict, _confirms, _corroboration, _kind_counts_text,
                                              _linking_ents, _ref, _via)
from voyager.analyzers.incident.phases import _phase


def logon_times(lg):
    """{source: [successful logon times, other logon times]}, each sorted: what `_logons_in` counts. Numbers only, shared
    with the events (a (time, result, source) tuple per logon held as much again as the times themselves)."""
    out = {}
    for e in lg:
        if e["t"] is not None:
            out.setdefault(e.get("sourcetype") or "", [[], []])[e["result"] != "success"].append(e["t"])
    for ok, bad in out.values():
        ok.sort()
        bad.sort()
    return out


def _logons_in(res, f):
    """The logons of a change's own source inside its window: "N successful and M failed logons", or ""."""
    t0, t1 = f["t0"], f["t1"]
    ok = bad = 0
    if t0 is not None and t1 is not None:
        ok, bad = (bisect.bisect_right(ts, t1) - bisect.bisect_left(ts, t0)
                   for ts in ((res.get("logons") or {}).get("times") or {}).get(f.get("st"), ([], [])))
    return f"{ok:,} successful and {bad:,} failed logons" if ok or bad else ""


def driver_text(v, code=str):
    where = "none outside" if not v["out"] else f"{v['out']:,} outside in {_plural(v['out_hours'], 'active hour')}"
    return (f"{code(v['value'])} ({v['typ']}, {_plural(v['inn'], 'event')} in the window, {where}"
            + (", first seen in the window)" if v["new"] else ")"))


def others_text(c):
    if c is None:
        return "none recorded: the pulls of this source kept no events in it."
    n, k = c["others"], c["new"]
    if not n:
        return "none."
    return (f"{_plural(n, 'other value')}, {k:,} of them first seen in the window; every value is in the "
            f"workbook (sheet Anomalous windows).")


def _evidence_count(s):
    n, k = s["payloads"], len(s["patterns"])
    return (f"{n:,} distinct payload{'s' if n != 1 else ''}" + (f" in {k:,} pattern{'s' if k != 1 else ''}"
                                                              if k != n else "") + ".")


def _item_lead(items):
    """Each folded payload's "Nx, first T: ", or nothing when all share them: the pattern line already says so."""
    if len({(c, t) for _, c, t in items}) == 1:
        return lambda c, t: ""
    return lambda c, t: f"{c:,}x, first {when(t)}: "


def _pattern_inl(g, hide=lambda x: x):
    """One pattern as inlines: its events, the pattern (or the payload, when it is the only one), where it sat, first
    time. A counted pattern (K3: what an attack tried) gives one example; its payloads are in the attack map."""
    n = g.get("distinct", len(g["items"]))
    text = g["items"][0][0] if n == 1 else g["pattern"]
    out = [f"{g['count']:,}x ", ("code", hide(text)),
           (f" {g['where']}" if g["where"] else "") + ("" if n == 1 else f", {n:,} distinct payloads")]
    if g.get("example"):
        out += [", for example ", ("code", hide(g["items"][0][0]))]
    return out + [f", first {when(g['first'])}"]


def _folded(g):
    """Whether a pattern's payloads are listed under it: more than one, and not counted with an example."""
    return len(g["items"]) > 1 and not g.get("example")


MAP_NOTE = "every payload of this detection is in the run's attack map"


def _map_href(f):
    return f"../../network/{f['map']}/map"


def _has_map(s):
    return bool(s["f"].get("map")) and s["f"]["rule"] != "net.creds"


def _context_detail(f):
    """A change's detail without the first-event time the card's when already shows (field digest v8)."""
    return mask(re.sub(r"^first event [^;]*;\s*", "", f.get("detail") or ""))


KINDS_NOTE = ("Each change lists the kinds of the key entities' events in it: each message with its values replaced "
              "(<ip>, <n>, <time>, <v>, <email>, <hex>, <id>) and <key> where a key entity sits, with its count, when it "
              "was seen in the window, the family that read it (what the event is and does), and its first event as "
              "the example.")


def _kind_items(e, examples):
    """The kinds of a change's events (Z2), with the family that read each (spec R2: what it is, its action, the
    canonical fields of its example), as list items."""
    from voyager.analyzers.incident import story
    if not e["kinds"]:
        return []
    if isinstance(e["kinds"], dict):            # pulled before kinds were counted: the samples the map kept
        old = e["kinds"]["old"]
        head = story.OLD_PULL + (f"; the {len(old):,} sample events kept in it follow" if old else
                                 "; no sample event was kept in it")
        return [head] + ([[f"sample event ({when(t)}): ", ("code", mask(raw))] for t, raw in old] if examples else [])
    out = []
    for k in e["kinds"]:
        span = f"at {when(k['first'])}" if k["first"] == k["last"] else f"from {when(k['first'])} to {when(k['last'])}"
        inl = [f"{_plural(k['n'], 'event')} {span}: ", ("code", mask(k["sig"]))]
        fam = " · ".join(x for x in (k.get("fam"), k.get("action")) if x)
        if fam or k.get("role"):
            inl.append(f" (read as {fam or 'its family'}" + (f", the key entity as {k['role']}" if k.get("role") else "")
                       + ")")
        if (k.get("forms") or 1) > 1:
            inl.append(f"; the most common of its {k['forms']:,} forms")
        if examples and k.get("fields"):
            inl += ["; fields: "] + [
                x for i, (f, v) in enumerate(sorted(k["fields"].items()))
                for x in ([", "] if i else []) + [(
                    "code",
                    f"{f}=****" if any(s in f.lower() for s in ("session", "secret", "token", "password", "cred"))
                    else f"{f}={_clip(mask(str(v)))}",
                )]
            ]
        if examples and k.get("raw"):
            early = k.get("t") is not None and e.get("t") is not None and k["t"] < e["t"]
            inl += [f"; example{' from before this change' if early else ''} ({when(k['t'])}): ",
                    ("code", mask(k["raw"]))]
        out.append(inl)
    return out


def _detection_items(s, again=False):
    """One detection in a card: its title, amount, severity and hosts, then its evidence (none when an earlier
    detection of the card already showed the same events)."""
    f = s["f"]
    sub = []
    hide = _hider([s])
    if s["patterns"] and not again:
        ev = []
        for g in s["patterns"]:
            folded = []
            if _folded(g):
                lead = _item_lead(g["items"])
                folded = [("details", f"The {len(g['items']):,} payloads",
                           [("ul", [[lead(c, t), ("code", hide(p))] for p, c, t in g["items"]])], False)]
            ev.append((_pattern_inl(g, hide), folded))
        if _has_map(s):
            ev.append([("a", _map_href(f), MAP_NOTE[0].upper() + MAP_NOTE[1:])])
        sub.append(("ul", [(f"evidence: {_evidence_count(s)}", [("ul", ev)])]))
    if f.get("detail") and (f.get("module") or not s["patterns"]):
        sub.append(("ul", [f"detail: {mask(f['detail'])}"]))
    if f.get("module") and f.get("related"):
        sub.append(("ul", [f"proof: {_proof_text(f['related'])}"]))
    return (f"{f['title']} ({_phase(s)}; {_amount(f)} from {_range(f['t0'], f['t1'])}; {f['sev']} severity; "
            f"{_hosts_of(s)})", sub)


def _proof_text(groups):
    """A module step's proof (#62): per kind, the records it rests on by source and time, with their evidence rows
    when the report holds them."""
    from voyager.analyzers.incident.report import _rows_text
    kinds = {}
    for g in groups:
        span = "" if g["t0"] is None else f" at {when(g['t0'])}" if g["t1"] in (None, g["t0"]) else \
            f" from {when(g['t0'])} to {when(g['t1'])}"
        rows = _rows_text(g.get("hits") or ())
        kinds.setdefault(g["what"], []).append(f"{g.get('count', len(g['records'])):,} in {g['source']}{span}"
                                               + (f" ({rows})" if rows else ""))
    return "; ".join(f"{what}: {', '.join(parts)}" for what, parts in kinds.items())


def _card(res, e, examples):
    """Level 3: one episode's card: when, where, why it stood out, how it links, its credentials, its entities and
    their role, the kinds of its events, the detections in it and their evidence."""
    from voyager.analyzers.incident import episodes, story
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    it = [f"when: {_range(e['t'], e['t1'])}; {_ep_amount(e)}; {_sev_word(e)}",
          f"where: {e['source']}" + (f", {', '.join(hosts)}" if hosts else "")]
    why = f"{mask(e['what'])}; {_context_detail(f)}" if e["kind"] == "change" else mask(f["criterion"])
    it.append(f"why it stood out: {why.rstrip('; ')}")
    if e["link"]:                                  # in time order (episodes.sequence), as the lines and table
        to, via = e["link"]["to"], e["link"]["via"]
        more = f" and {_plural(len(via) - 1, 'other shared entity')}" if len(via) > 1 else ""
        if episodes.sequence(to, e) == "overlapping":
            it.append(["link: overlapping windows with ", ("a", f"#{to['n']}", to["n"]),
                       f" ({mask(to['what'])}), linked by {mask(to['ents'][via[0]])}{more}"])
        else:
            it.append(["link: follows ", ("a", f"#{to['n']}", to["n"]),
                       f" ({mask(to['what'])}), {gap(e['t'] - to['t'])} later, shown via "
                       f"{mask(to['ents'][via[0]])}{more}"])
    elif e["led"]:
        for head, word, eps in (("link: followed by ", " via ",
                                 [o for o in e["led"] if episodes.sequence(e, o) != "overlapping"]),
                                ("link: overlapping windows with ", ", linked by ",
                                 [o for o in e["led"] if episodes.sequence(e, o) == "overlapping"])):
            if eps:
                it.append([head] + [x for i, o in enumerate(eps) for x in
                                    ([", "] if i else []) + [("a", f"#{o['n']}", o["n"]),
                                                             f"{word}{mask(e['ents'][_via(o, e)])}"]])
    else:
        it.append("link: no entity shared with another episode (not linked to the scenario)")
    for lk in e["also"]:
        it.append(["also shares ", ("code", mask(lk["to"]["ents"][lk["via"][0]])), " with ",
                   ("a", f"#{lk['to']['n']}", lk["to"]["n"]), f" ({mask(lk['to']['what'])})"])
    for o, k in _confirms(e):
        it.append(_corroboration(o, k))
    if e["creds"]:
        # Criterion-based display (no numeric cap): list small sets inline; summarise larger sets as a
        # range/count pointing to Credentials found so an episode never floods with hundreds of inline tags.
        clear_creds = [r for r in e["creds"] if r.get("verdict") == "in clear"]
        non_clear = [r for r in e["creds"] if r.get("verdict") != "in clear"]
        if clear_creds:
            if len(clear_creds) <= 3:
                items = [x for i, r in enumerate(clear_creds)
                         for x in ([", "] if i else []) + [("a", f"#cred-{r['n']}", r["n"])]]
            else:
                ordered_c = sorted(clear_creds, key=lambda r: _natural(r.get("n") or ""))
                items = [f"{len(ordered_c):,} in clear (", _ref(ordered_c[0]["n"], cred=True), "–",
                         _ref(ordered_c[-1]["n"], cred=True), ")"]
            extra_s = ", ".join(f"{n:,} {v}" for v, n in sorted(_by_verdict(non_clear).items()))
            items.append(f"; plus {extra_s} (values in Credentials found)" if non_clear
                         else " (values in Credentials found)")
            it.append(["credentials: "] + items)
        else:
            extra_s = ", ".join(f"{n:,} {v}" for v, n in sorted(_by_verdict(non_clear).items()))
            it.append(f"credentials: {extra_s} (no clear secrets; see Credentials found)")
    rl = story.roles_text(e)
    if rl:
        it.append(f"role: {rl}")
    c = (res.get("windows") or {}).get(f.get("id")) if e["kind"] == "change" else None
    if c is not None:
        drvs, other_drvs = c["drivers"], []
        if len(drvs) > 5:                          # many: the linking ones named, the rest counted by kind
            linking = _linking_ents(e)
            other_drvs = [(v["typ"], str(v["value"]).lower()) for v in drvs
                          if (v["typ"], str(v["value"]).lower()) not in linking]
            drvs = [v for v in drvs if (v["typ"], str(v["value"]).lower()) in linking]
        drv_inlines = [x for i, v in enumerate(drvs)
                       for x in (["; "] if i else []) + [("code", mask(v["value"])), driver_text(v)[len(v["value"]):]]]
        if other_drvs:
            summary_s = f"{_kind_counts_text(other_drvs)} (all listed in workbook sheet Anomalous windows)"
            drv_inlines.append((f"; plus {summary_s}") if drv_inlines else summary_s)
        it.append(["drivers: "] + (drv_inlines or ["none met the criterion"]))
        it.append(f"other values: {others_text(c)}")
    elif e["kind"] == "change":
        it.append(f"other values: {others_text(None)}")
    if e["kind"] == "change":
        lg = _logons_in(res, f)
        if lg:
            it.append(f"logons in it: {lg}")
    B = [("h", 3, f"{e['n']}: {f['title']} in {e['source']}", None), ("ul", it)]
    kinds = _kind_items(e, examples)
    if kinds:
        B.append(("ul", [(f"kinds of its events ({len(kinds):,}):", [("ul", kinds[:3])])]))
        if len(kinds) > 3:
            B.append(("details", f"{_plural(len(kinds) - 3, 'more kind')} of its events", [("ul", kinds[3:])], False))
    dets, seen = [], {}
    told = {id(s): n == 0 and bool(s["hits"]) for s, n in zip(steps, fresh_counts(steps))}
    for s in steps:                                # a recurring rule: its first detection, then how often it recurs
        seen.setdefault((s["f"]["rule"], s["f"]["source"]), []).append(s)
    for same in seen.values():
        dets.append(_detection_items(same[0], told[id(same[0])]))
        if len(same) > 1:
            dets.append(f"{same[0]['f']['title']} recurs: {_plural(len(same) - 1, 'more episode')} of it from "
                        f"{when(same[1]['f']['t0'])} to {when(max(x['f']['t1'] or x['f']['t0'] for x in same))}, "
                        f"{_plural(sum(x['f']['count'] for x in same[1:]), 'event')} (each in the workbook, sheet "
                        f"Findings)")
    if dets:
        B.append(("ul", [("detections in it:" if e["kind"] == "change" else "detection:", [("ul", dets)])]))
    return ("card", e["n"], e["cats"], B)
