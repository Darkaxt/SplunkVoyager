"""The report's model: detections (steps), changes of the key entities' behaviour, phases, indicators and the
credentials found, from the anomalies and logon findings; the episodes are built from it once."""
from voyager.analyzers.incident.evidence import _channel, _event_text, isolate, patterns
from voyager.analyzers.incident.fmt import _span
from voyager.analyzers.incident.phases import PHASES, phase_of


class StepEvents:
    """Lazy sequence of (t, host, _event_text(raw)) for a step's hits + raw_events.
    Keeps hit indices rather than duplicating every hit's raw event text in memory."""

    __slots__ = ("_hits", "_refs")

    def __init__(self, hits, refs):
        self._hits = hits
        self._refs = refs

    def __len__(self):
        return len(self._refs)

    def __bool__(self):
        return bool(self._refs)

    def _resolve(self, ref):
        t, is_hit, payload = ref
        if is_hit:
            h = self._hits[payload]
            return (t, h["host"], _event_text(str(h["raw"] or "")))
        return (t, payload[0], payload[1])

    def __iter__(self):
        for ref in self._refs:
            yield self._resolve(ref)

    def __getitem__(self, item):
        if isinstance(item, slice):
            return [self._resolve(r) for r in self._refs[item]]
        return self._resolve(self._refs[item])


def _seed_values(ed):
    from voyager.analyzers.anomalies import detect
    case = detect._case(ed)
    vals = [s.get("value", "") for s in case.get("seeds", [])]
    for g in (case.get("groups") or {}).values():
        vals += list(g.get("values") or [])
    return {v.lower() for v in vals if v}


def build(res, seeds):
    """The report's model: the detections ("steps", with payloads, entities, credentials), the changes of the key
    entities' behaviour ("context"), phases, indicators and credentials. episodes.build turns them into the one
    episode model (spec R5): its numbers, links and scenario."""
    from voyager import pivot_graph
    from voyager.analyzers.anomalies import rules
    from voyager.analyzers.incident import creds as cr, episodes
    hits = res["hits"]
    steps, context = [], []
    found = {}                                   # (value, account) -> its row in "Credentials found" (L2)

    def register(c, f, channel, host, t, hit=None, run=None, events=1):
        if cr.is_noise_placeholder(c["value"]):
            return None
        k = (c["value"], (c.get("account") or "").lower())
        r = found.get(k)
        if r is None:
            v, why = cr.verdict(c["value"], fields=(c["field"],))
            found[k] = r = {"value": c["value"], "account": c.get("account") or "", "verdict": v, "why": why,
                            "shape": cr.shape(c["value"]), "fields": {}, "channels": {}, "sources": {}, "hosts": set(),
                            "t0": None, "t1": None, "events": 0, "steps": [], "hits": set(), "runs": {}}
        r["fields"][c["field"]] = None
        if r["verdict"] == cr.CLEAR:
            v2, why2 = cr.verdict(c["value"], fields=tuple(r["fields"]))
            if v2 != r["verdict"]:
                r["verdict"], r["why"] = v2, why2
        r["channels"][channel] = None
        r["sources"][f["source"]] = None
        for x in ([host] if isinstance(host, str) else host or []):
            if x:
                r["hosts"].add(x)
        for x in (t if isinstance(t, (list, tuple)) else (t, t)):
            if x is not None:
                r["t0"] = x if r["t0"] is None or x < r["t0"] else r["t0"]
                r["t1"] = x if r["t1"] is None or x > r["t1"] else r["t1"]
        if hit is None or hit not in r["hits"]:
            r["events"] += events
        if hit is not None:
            r["hits"].add(hit)
        if run:
            r["runs"][run] = None
        return r

    for f in res["findings"]:
        payloads, event_refs, ents, hosts, sigs = {}, [], {}, set(), {}
        from_text = set()                       # the entities cut from event text: key matching reads that text itself
        mine, mine_ids, saw_cred = [], set(), False  # a set beside the list: thousands of values in one step (review)
        for c in f.get("creds") or []:           # a network run's credentials, with their values (L4)
            saw_cred = True
            r = register(c, f, "url", c.get("hosts"), (c.get("t0"), c.get("t1")), run=f.get("map"),
                         events=int(c.get("events") or 0))
            if r is not None and id(r) not in mine_ids:
                mine_ids.add(id(r))
                mine.append(r)
        for i in f.get("hits") or []:
            h = hits[i]
            raw = str(h["raw"] or "")
            text = _event_text(raw)
            event_refs.append((h["t"], True, i))
            if h["host"]:
                hosts.add(h["host"])
            if f["rule"] == "ids.alert":
                a = rules.ids_alert(h["raw"]) or {}
                sig = a.get("signature") or f.get("signature") or "(unreadable)"
                sigs[sig] = sigs.get(sig, 0) + 1
                http_ctx = ""
                if a.get("http_host") or a.get("http_url"):
                    m_s = f"{a['http_method']} " if a.get("http_method") else ""
                    http_ctx = f" [{m_s}{a.get('http_host') or ''}{a.get('http_url') or ''}]"
                p = (sig + (f" ({a['category']})" if a.get("category") else "")
                     + f": {a.get('src') or '?'} -> {a.get('dst') or '?'}{http_ctx}", "")
                if a.get("http_host"):
                    ents.setdefault(("domain" if "." in a["http_host"] else "host", a["http_host"]), []).append(h["t"])
                if a.get("http_url") and a.get("http_host"):
                    ents.setdefault(("url", f"{a['http_host']}{a['http_url']}"), []).append(h["t"])
            else:
                p = isolate(raw, f["rule"])
            decoded = f["rule"] in ("leak.secret", "leak.token", "leak.key", "leak.kerb_hash")
            known = set()
            for c in cr.collect_event(raw, decoded=decoded):
                key = c["value"], (c.get("account") or "").lower(), c["field"]
                if key in known:
                    continue
                known.add(key)
                saw_cred = True
                r = register(c, f, _channel(p[1]) if f["rule"] != "ids.alert" else "log", h["host"], h["t"], hit=i)
                if r is not None and id(r) not in mine_ids:
                    mine_ids.add(id(r))
                    mine.append(r)
            slot = payloads.get(p)
            if slot is None:
                payloads[p] = slot = [1, h["t"], set()]
            else:
                slot[0] += 1
                if h["t"] is not None and (slot[1] is None or h["t"] < slot[1]):
                    slot[1] = h["t"]
            if h["host"]:
                slot[2].add(h["host"])
            for typ, val in pivot_graph.extract(text, h["host"] or None):
                if val.lower() not in seeds:
                    ents.setdefault((typ, val), []).append(h["t"])
                    from_text.add((typ, val))
        for t, h, raw in f.get("raw_events") or []:     # a logon step's own logons (spec R4)
            event_refs.append((t, False, (h, _event_text(raw))))
            if h:
                hosts.add(h)
        for a in f.get("addresses") or []:
            if a.lower() not in seeds:
                ents.setdefault(("ip", a), []).append(f["t0"])
        for a in f.get("accounts") or []:              # a logon step's accounts
            if a.lower() not in seeds and pivot_graph.valid_entity("account", a):
                ents.setdefault(("account", a), []).append(f["t0"])
        hosts.update(f.get("hosts") or [])
        if f["rule"].startswith("net."):             # a network step's sites: the host its link can share (K3)
            for h in f.get("hosts") or []:
                ents.setdefault(("host", h), []).append(f["t0"])
        if f.get("cat") == "kerberos":               # DC/target FQDNs can link to change-window domain drivers
            for h in f.get("hosts") or []:
                if "." in h and h.lower() not in seeds:
                    ents.setdefault(("domain", h), []).append(f["t0"])
        if f["rule"] == "web.cmd" and payloads and all(w == "run as a process" for _, w in payloads):
            # process records show a command that ran, not one injected through a request (field digest v13)
            f = dict(f, title="Shell command")
        event_refs.sort(key=lambda e: (e[0] is None, e[0] or 0))
        pats = f.get("patterns")                   # a network step's patterns, read from its attack store (K3)
        s = {"f": f, "phase": phase_of(f), "hits": set(f.get("hits") or []), "hosts": sorted(hosts), "ents": ents,
             "text_ents": from_text, "sigs": sigs,
             "payloads": f.get("payloads", 0) if pats is not None else len(payloads),
             "patterns": pats if pats is not None else patterns(payloads),
             "events": StepEvents(hits, event_refs), "creds": mine}
        # L3: a credential step whose values are none in clear (a hash, a mask, a reference, a key ID, or dropped noise)
        # is not an attack step; verifiable non-clear values stay in "Credentials found" with their verdicts
        if f["rule"] in ("leak.secret", "leak.token", "net.creds") and (
                (saw_cred and not mine) or (mine and all(r["verdict"] not in (cr.CLEAR, cr.TOKEN) for r in mine))):
            continue
        for r in mine:
            r["steps"].append(s)
        # a change of the key entities' behaviour (a new source, a return, a busy window, a spike) or a detection:
        # both become episodes (spec R5); episodes.build numbers them
        (context if episodes.is_change(s) else steps).append(s)
    # Deduplicate unnamed row (val, "") into its named row (val, acct) when only one account is associated with val
    by_val = {}
    for (v, acct), r in list(found.items()):
        by_val.setdefault(v, []).append((acct, r))
    for v, pairs in by_val.items():
        named = [(a, r) for a, r in pairs if a]
        unnamed = [r for a, r in pairs if not a]
        if len(named) == 1 and unnamed:
            tgt = named[0][1]
            for u in unnamed:
                tgt["fields"].update(u["fields"])
                tgt["channels"].update(u["channels"])
                if tgt["verdict"] == cr.CLEAR:
                    v2, why2 = cr.verdict(tgt["value"], fields=tuple(tgt["fields"]))
                    if v2 != tgt["verdict"]:
                        tgt["verdict"], tgt["why"] = v2, why2
                tgt["sources"].update(u["sources"])
                tgt["hosts"].update(u["hosts"])
                tgt["events"] += u["events"] - len(tgt["hits"] & u["hits"])
                tgt["hits"].update(u["hits"])
                tgt["runs"].update(u["runs"])
                if u["t0"] is not None and (tgt["t0"] is None or u["t0"] < tgt["t0"]):
                    tgt["t0"] = u["t0"]
                if u["t1"] is not None and (tgt["t1"] is None or u["t1"] > tgt["t1"]):
                    tgt["t1"] = u["t1"]
                for st in u["steps"]:
                    if all(x is not st for x in tgt["steps"]):
                        tgt["steps"].append(st)
                    new_creds, seen_ids = [], set()
                    for x in st["creds"]:
                        item = tgt if x is u else x
                        if id(item) not in seen_ids:
                            seen_ids.add(id(item))
                            new_creds.append(item)
                    st["creds"] = new_creds
                found.pop((v, ""), None)
    creds = sorted(found.values(), key=lambda r: (r["t0"] is None, r["t0"] or 0, r["verdict"] != cr.CLEAR,
                                                  r["value"], r["account"]))
    for n, r in enumerate(creds, 1):
        r["n"] = f"K{n}"

    timed = sorted((s for s in steps if s["f"]["t0"] is not None), key=lambda s: s["f"]["t0"])
    # a step seen over at least half the period is background (scanning, a noisy rule): it comes before and after
    # everything else, so it cannot be shown to have started anything (owner, shapes #1: "the initial entry makes no
    # sense" for Path traversal seen over weeks). It stays a step; it is only not taken as how it started.
    p0, p1 = (res.get("period") or [None, None])[:2]
    def _rule_span(f):                             # a rule's episodes are judged by the rule's whole span
        a, b = f.get("span") or [f["t0"], f["t1"]]
        return (b - a) if a is not None and b is not None else 0
    wide = [s for s in timed if p0 is not None and p1 is not None and p1 > p0 and 2 * _rule_span(s["f"]) >= p1 - p0]

    phases = []
    for key, label, tech, action in PHASES:
        mine = [s for s in steps if s["phase"] == key]
        if not mine:
            continue
        t0, t1 = _span(mine)
        phases.append({"key": key, "label": label, "tech": tech, "action": action, "steps": mine, "t0": t0, "t1": t1})

    indicators = {}
    for s in steps:
        for k, ts in s["ents"].items():
            d = indicators.setdefault(k, {"ts": [], "steps": []})
            d["ts"] += [t for t in ts if t is not None]
            if all(x is not s for x in d["steps"]):
                d["steps"].append(s)                     # its episode is named when the report is written
    return {"steps": steps, "context": context, "phases": phases, "indicators": indicators, "wide": wide,
            "creds": creds, "keys": sorted(seeds), "episodes": None}


def episodes_of(res, model):
    """The model's episodes (spec R5, R6), built once (prepare builds them; a caller of build alone gets them here)."""
    if model.get("episodes") is None:
        from voyager.analyzers.incident import episodes
        model["episodes"] = episodes.build(res, model)
    return model["episodes"]
