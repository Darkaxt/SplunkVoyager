"""Spec R5, R6 (stage A3): one episode model. Every change of a key entity's behaviour (a new source, a return after a
silence, a busy window, a spike) and every detection is an episode, numbered E1..En in time order; credentials stay
K1..Kn. A detection inside a change's window in the same source is part of that change's episode; a detection that
matched the same events as an earlier one is that activity seen twice, part of the earlier episode.

One linker: an episode is linked to an earlier one when both hold an entity other than the key entities (the most
specific shared entity, held by the fewest episodes, decides); sharing is the link, and whether one follows the other
is their windows' time relation alone (sequence: one ends before the other starts, or they overlap); time alone links
nothing, and two episodes of one rule in one source (a recurring pattern) never link to each other. The report answers how the key entities were compromised: the
scenario is a linked group holding a key entity (a change of its behaviour, or a detection whose events or entities
name it or one of its expansions); it starts at its first linked episode. A linked group no key entity takes part in is
unrelated activity, told apart, never the scenario. An episode another sourcetype's episode holds an entity of, within
CORR_GAP of it, shares that entity with it in time (told as shared, never as confirmation: an entity and a time do
not show the same fact); the same sourcetype stored in another index is the same source repeating itself.

A host is the machine that wrote the events: two episodes of one source on one host are that source's own events,
not a link; a host links episodes of different sources (a logon on it, then a command run on it).

A change is drift of the key entities' behaviour: a new source, a return after a silence, a busy window, a spike of
events or bytes, activity at unusual hours. Every other finding (attack patterns, credentials, HTTP error bursts,
secret reads, oversized responses, logons, IDS alerts) is a detection.

A detection recurring over at least half the period (background) is one episode: its later episodes in the same
source are folded into the first.

What is not linked: a background detection is baseline, and so is a change before the scenario began, whatever its
severity (drift that shares nothing with the scenario); any other episode, and every detection of high severity, is
listed as not linked to the scenario (an attack pattern is never buried in the baseline). Without any link there is
no chain, and initial access is not established.

Generic: no wording of a particular source or attack. Reads only the report's model (build) and the windows'
contents (window.contents)."""
import bisect
import ipaddress
import re

from voyager.analyzers.incident import story

CORR_GAP = 3600         # two episodes of different sources holding one entity within an hour share it in time
SEV = {"high": 0, "medium": 1, "low": 2}
CRITERION_LINK = ("an episode is linked to an earlier one when both hold an entity other than the key entities; the "
                  "most specific shared entity (held by the fewest episodes) decides; a change links only through "
                  "what sets its window apart (its drivers and the values first seen in it) and through the "
                  "detections inside it, never through a value steady across its source; an episode left without a "
                  "link is linked to the first later one sharing an entity with it; sharing is the link, not an "
                  "order: one episode follows another only when its window starts after the other's has ended, and "
                  "overlapping or identical windows are told as overlapping; time alone links nothing and two "
                  "episodes of one rule in one source never link to each other")
CRITERION_CORR = (f"an episode shares one of its entities (other than the key entities) with an episode of another "
                  f"sourcetype within {CORR_GAP // 60} minutes of it; that is told as shared, whatever either "
                  f"episode is (an entity and a time do not show that both saw the same fact); the same sourcetype in "
                  f"another index is that source repeating itself")
CRITERION_OWN = ("the report is about the values the user selected: it tells the events that name one of them (an account "
                 "of another domain is another account) or hold a password the logs disclose as theirs, never one that "
                 "only shares their host, address, domain or time; every other "
                 "detection in the same logs is counted, and listed in the workbook")
CRITERION_KEY = ("the scenario is a linked group a key entity takes part in: a change of its behaviour, or a detection "
                 "whose events or entities name it (or a value expanded from it); a linked group no key entity takes "
                 "part in is unrelated activity")
CRITERION_REST = ("an episode no other episode shares an entity with is not linked to the scenario; a detection "
                  "recurring over at least half the period (one episode, its recurrences folded in), or a change "
                  "(new source, return, busy window, spike, unusual hours) before the scenario began, is baseline; any "
                  "other episode, and any detection of high severity, is listed as not linked")
DRIFT = ("timeline.new", "timeline.back", "timeline.busy", "timeline.spike", "timeline.volume", "timeline.offhours")
CRITERION_HOST = ("a host (the machine that wrote the events) links episodes of different sources only: two episodes of "
                  "one source on one host are that source's own events")


def _key(typ, v):
    return (typ, str(v).lower())


def is_change(s):
    """Whether a finding is drift of the key entities' behaviour (a change), not a detection."""
    return s["f"]["rule"] in DRIFT


def _change(w, cont, kinds, keys):
    from voyager import pivot_graph as _pg
    f = w["f"]
    vals = [v for v in ((cont.get(f.get("id")) or {}).get("values") or [])
            if str(v["value"]).lower() not in keys and _pg.valid_entity(v.get("typ"), v.get("value"))]
    fs = f.get("first_seen")                     # A1: first seen with its key entity; older results: in the source
    seen = {_key(e["typ"], e["value"]) for e in fs} if fs is not None else None
    label = "first seen with the key entity" if fs is not None else "first seen here"
    notes = {}
    for v in vals:
        k = _key(v["typ"], v["value"])
        new = k in seen if seen is not None else v["new"]
        notes[k] = ", ".join(x for x, on in ((label, new), ("driver", v["driver"])) if on)
    return {"kind": "change", "obj": w, "what": story._onset_what(f),
            "ents": {_key(v["typ"], v["value"]): str(v["value"]) for v in vals}, "notes": notes,
            "drivers": {_key(v["typ"], v["value"]) for v in vals if v["driver"]},
            # what can link it: what sets its window apart, never a value steady across its source
            "linkable": {k for k, n in notes.items() if n},
            # Z2: the kinds of its events; {"old": samples}: pulled before they were counted; False: not looked up
            "kinds": kinds.get(f.get("id"), False)}


def _detection(s, keys):
    ents = story._step_ents(s, keys)
    return {"kind": "detection", "obj": s, "what": s["f"]["title"], "ents": ents, "notes": {},
            "drivers": set(), "kinds": False, "linkable": set(ents)}


def _split_vals(val):
    return {v.strip().lower() for v in str(val or "").split(" | ") if v.strip()}


def _looks_ip(v):
    s = str(v or "").strip()
    return bool(s) and (":" in s or all(c in "0123456789." for c in s) and s.count(".") == 3)


def _step_identity(s):
    """Extract subject values, accounts, typed entities, and all entity values of a detection step (or raw finding)."""
    f = s["f"] if isinstance(s, dict) and "f" in s else s
    s_subj = _split_vals(f.get("value"))
    s_accts = {str(a).strip().lower() for a in (f.get("accounts") or ()) if str(a).strip()}
    s_addrs = {str(a).strip().lower() for a in (f.get("addresses") or ()) if str(a).strip()}
    s_typed = set()
    if isinstance(s, dict) and "f" in s:
        ents = s.get("ents") or ()
        for item in (ents.keys() if isinstance(ents, dict) else ents):
            if isinstance(item, (list, tuple)) and len(item) == 2 and str(item[1]).strip():
                typ, low = str(item[0]), str(item[1]).strip().lower()
                s_typed.add((typ, low))
                if typ == "account":
                    s_accts.add(low)
        for h in (s.get("hosts") or ()):
            hl = str(h or "").strip().lower()
            if hl:
                s_typed.add(("host", hl))
    for h in (f.get("hosts") or ()):
        hl = str(h or "").strip().lower()
        if hl:
            s_typed.add(("host", hl))
    for a in s_accts:
        s_typed.add(("account", a))
    for ip in s_addrs:
        s_typed.add(("ip", ip))
    s_vals = s_subj | s_accts | s_addrs | {low for (_t, low) in s_typed}
    return f, s_subj, s_accts, s_typed, s_vals


def _home_score(s, e, ident=None):
    """Score attribution of detection s into change episode e (0 = incompatible, 1 = window entity, 2 = subject match).
    Requires compatible source, compatible time window, and non-conflicting entity/role overlap. `ident`: s's
    _step_identity, when the caller scores it against several windows."""
    f, s_subj, s_accts, s_typed, s_vals = ident or _step_identity(s)
    if e["kind"] != "change" or e["t"] is None or f.get("t0") is None:
        return 0
    if not (e["t"] <= f["t0"] <= e["t1"]):
        return 0
    if f.get("t1") is not None and f["t1"] > e["t1"]:
        return 0
    is_logon = (f.get("cat") == "logon")
    if is_logon:
        sts = [x.strip() for x in str(f.get("st") or "").split(",") if x.strip()]
        if e["obj"]["f"].get("st", "") not in sts:
            return 0
    elif e["source"] != f["source"]:
        return 0

    e_subj = _split_vals(e["obj"]["f"].get("value"))
    e_typed = set(e.get("_base_ents") if "_base_ents" in e else (e.get("ents") or ()))
    e_ent_vals = {low for (_t, low) in e_typed}
    e_accts = {low for (typ, low) in e_typed if typ == "account"}
    e_subj_accts = {v for v in e_subj if not _looks_ip(v)}

    # Reject explicit account or subject conflicts (e.g. bob's event on a shared DC must not join alice's window)
    if s_accts and e_subj_accts and not (s_accts & (e_subj_accts | e_accts)):
        return 0
    if s_subj and e_subj and not (s_subj & e_subj) and not (s_subj & e_ent_vals):
        return 0

    # Strong match: shares the change's subject key entity (or account role)
    if e_subj and (e_subj & s_vals):
        return 2
    if is_logon:
        # Logons must share an account or non-host entity with the change window, never sourcetype/host alone
        if (e_accts & (s_accts | s_subj)):
            return 2
        non_host = {k for k in (e_typed & s_typed) if k[0] != "host"}
        return 1 if non_host else 0
    if (e_typed & s_typed) or (e_ent_vals & s_vals):
        return 1
    # Entity-less change windows never attribute detections on source+time alone (kept in separate `context`).
    return 0


def _hit_entities(i, hits, cache):
    if i not in cache:
        from voyager import pivot_graph
        from voyager.analyzers.incident import _event_text

        h = hits[i]
        # Same bounded normalization and credential protection as the report's event reader.
        cache[i] = {_key(typ, v) for typ, v in pivot_graph.extract(_event_text(h["raw"]), h.get("host"))}
    return cache[i]


def _scoped_credentials(steps, hits, source, lo, hi, accepts):
    found = {}
    for s in steps:
        f = s["f"]
        if f["source"] != source:
            continue
        for row in s.get("creds") or ():
            if id(row) in found:
                continue
            for i in row["hits"] & s["hits"]:
                h = hits[i]
                if h["t"] is None or not lo <= h["t"] <= hi:
                    continue
                if any(h.get(k) and f.get(k) and h[k] != f[k] for k in ("idx", "st")):
                    continue
                if accepts(i):
                    found[id(row)] = row
                    break
    return list(found.values())


def _window_credentials(e, hits, cache, labels=None):
    """Only a particular occurrence, not a credential's aggregated hosts or dates, can place it in a window. A change
    of a searched password's events names it by its label (labels: the password, lowercased, to its label), never
    its value, which no event's entities hold: its rows of that password in the window are its own."""
    subject = _split_vals(e["obj"]["f"].get("value"))
    entities = e["_base_ents"]
    hosts = {v for typ, v in entities if typ == "host"}
    lo, hi = e["t"], e["t1"]
    if lo is None or hi is None or not (subject or entities):
        return []
    own = {str(v).lower() for v, lab in (labels or {}).items() if str(lab).strip().lower() in subject}
    if own:
        rows = _scoped_credentials([e["obj"], *e["inside"]], hits, e["source"], lo, hi,
                                   lambda i: not hosts or str(hits[i].get("host") or "").lower() in hosts)
        return [r for r in rows if str(r.get("value") or "").lower() in own]

    def accepts(i):
        if hosts and str(hits[i].get("host") or "").lower() not in hosts:
            return False
        actual = _hit_entities(i, hits, cache)
        return bool(subject & {v for _, v in actual} if subject else entities & actual)

    return _scoped_credentials([e["obj"], *e["inside"]], hits, e["source"], lo, hi, accepts)


def _detection_credentials(e, hits, cache):
    """A folded hit contributes only if it corroborates an opening occurrence, not the widened episode."""
    opening = e["obj"]
    rows = list(opening.get("creds") or ())
    if not any(s.get("creds") for s in e["inside"]):
        return rows
    f = opening["f"]
    lo, hi = f["t0"], f["t1"] if f["t1"] is not None else f["t0"]
    if lo is None:
        return rows
    subject = _split_vals(f.get("value"))

    def origin(h):
        return (str(h.get("host") or "").lower(), *(h.get(k) or f.get(k) for k in ("idx", "st")))

    evidence = {}
    for i in opening["hits"]:
        h = hits[i]
        if h.get("host") and h["t"] is not None and lo <= h["t"] <= hi:
            actual = _hit_entities(i, hits, cache)
            evidence.setdefault(origin(h), set()).update(
                (typ, v) for typ, v in actual if typ != "host" and (not subject or v in subject))

    def accepts(i):
        actual = evidence.get(origin(hits[i]))
        return bool(actual and actual & _hit_entities(i, hits, cache))

    seen = {id(row) for row in rows}
    rows.extend(row for row in _scoped_credentials(e["inside"], hits, e["source"], lo, hi, accepts)
                if id(row) not in seen)
    return rows


def _home_of(f, e):
    """Whether detection f (finding or step) sits in change e's window with compatible source, time, and entity."""
    return _home_score(f, e) > 0


def _shared(a, b, spread):
    """The entities two episodes share, the most specific first; a host only across sources."""
    return sorted((k for k in a["linkable"] & b["linkable"] if k[0] != "host" or a["source"] != b["source"]),
                  key=lambda k: (spread[k], k))


def _same_pattern(a, b):
    """Two episodes of one rule in one source (whether recurring detections or recurring drift spikes)
    never link to each other — unless both are change windows containing high-severity detections
    (e.g. separate security-group-add spikes that share a concrete non-key entity)."""
    if not (a["kind"] == b["kind"] and a["source"] == b["source"]
            and a["obj"]["f"]["rule"] == b["obj"]["f"]["rule"]):
        return False
    if a["kind"] == "change" and a.get("inside") and b.get("inside"):
        a_hi = any(s["f"].get("sev") == "high" for s in a["inside"])
        b_hi = any(s["f"].get("sev") == "high" for s in b["inside"])
        if a_hi and b_hi:
            return False
    return True


def sequence(a, b):
    """The one order relation the report tells two episodes by: "before" when a's window ends before b's starts,
    "after" when b's ends before a's starts, "overlapping" otherwise (overlapping or identical windows: neither
    follows the other, and an overlap does not show their events were simultaneous either); None when either has no
    time."""
    if a.get("t") is None or b.get("t") is None:
        return None
    end_a = a["t"] if a.get("t1") is None else a["t1"]
    end_b = b["t"] if b.get("t1") is None else b["t1"]
    return "before" if end_a < b["t"] else "after" if end_b < a["t"] else "overlapping"


def in_time_order(eps):
    """Episodes in time order, in runs of overlapping windows (by sequence): a run's episodes are told together,
    and an order ("->") only between runs, where every window of a run ends before the next run starts."""
    def end(e):
        return e["t"] if e.get("t1") is None else e["t1"]
    runs, last = [], None                           # last: the episode of the current run ending last
    for e in sorted(eps, key=lambda e: (e.get("t") is None, e.get("t") or 0.0)):
        if last is not None and sequence(last, e) == "overlapping":
            runs[-1].append(e)
            if end(e) > end(last):
                last = e
        else:
            runs.append([e])
            last = e if e.get("t") is not None else None
    return runs


def steps_of(e):
    """The detections of an episode: its own, then the ones inside it."""
    return ([] if e["kind"] == "change" else [e["obj"]]) + e["inside"]


def _feed(e):
    """The sourcetype an episode was read from (its source when the finding names none): one feed stored in several
    indexes is one source."""
    f = e["obj"]["f"]
    return str(f.get("st") or e["source"] or "").strip().lower()


_TOKEN = re.compile(r"[\w.\-@\\$:]+")


def _account(v):
    """(user, domain) of an account named DOMAIN\\user, user@domain or user, case-folded; domain "" when it names
    none."""
    s = str(v or "").strip().strip(".").casefold()
    if "\\" in s:
        dom, _, user = s.rpartition("\\")
        return user, dom.strip("\\")
    user, _, dom = s.partition("@")
    return user, dom


def _ip(v):
    s = str(v or "").strip().strip("[]")
    if s[:1] not in _IP_START or not ("." in s or ":" in s):        # most words of a text: no parser is asked
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip                   # ::ffff:192.0.2.1 is 192.0.2.1


_WITH_PORT = re.compile(r"\s*(?:\[([^\]]+)\]|([\d.]+)):\d{1,5}\s*")
_IP_START = frozenset("0123456789abcdefABCDEF:")
TOKENS = 100_000                                    # words whose answer is kept: a log repeats its words


def _name(v):
    return str(v or "").strip().strip(".").casefold()


class KeyEntities:
    """The key entities as typed identities (#119), the one place that decides whether a value names one: an account
    by its user (exact, case-folded) and its domain when both sides name one (a side without a domain matches any; the
    short name of a domain is that domain);
    an address by address equality; a host or any other entity by its normalised name. Text counts only through its
    tokens, read after the shared bounded decoder (encoded.views: URL escapes, Base64, at most twelve views); never a
    substring. Each match gives the key entities as the case names them. A leaked password searched as a credential
    seed (labels: its value, lowercased, to how the report names it, "password of jdoe (K1)") is a key entity too: by
    its whole value (a credential row's) or by its label (a change's value, as detect names it), whatever characters
    it holds; shown(key) names it by its label, never its value."""

    def __init__(self, keys, labels=None):
        self.keys = list(dict.fromkeys(str(k).strip() for k in keys or () if str(k or "").strip()))
        self._ips, self._accts, self._names = {}, [], {}
        self._tokens = {}
        self._label = {}                            # a password key -> its label
        self._creds = {}                            # a password's value or label, case-folded -> its keys
        for v, lab in (labels or {}).items():
            for k in self.keys:
                if k.casefold() == str(v).strip().casefold():
                    self._label[k] = str(lab)
                    for w in (k, lab):
                        self._creds.setdefault(str(w).strip().casefold(), set()).add(k)
        for k in self.keys:
            ip = _ip(k)
            if ip is not None:
                self._ips.setdefault(ip, set()).add(k)
                continue
            self._accts.append((_account(k), k))
            self._names.setdefault(_name(k), set()).add(k)
        self._users = {u for (u, _), _ in self._accts}

    def __bool__(self):
        return bool(self.keys)

    def account(self, v):
        user, dom = _account(v)
        if user not in self._users:
            return set()
        from voyager.cred_seeds import same_domain
        return {k for (ku, kd), k in self._accts if user and ku == user and same_domain(kd, dom)}

    def address(self, v):
        ip = _ip(v)
        if ip is None and (m := _WITH_PORT.fullmatch(str(v or ""))):
            ip = _ip(m[1] or m[2])
        return set(self._ips.get(ip, ())) if ip is not None else set()

    def name(self, v):
        return set(self._names.get(_name(v), ()))

    def credential(self, v):
        """A password key by its whole value or its label."""
        return set(self._creds.get(str(v or "").strip().casefold(), ()))

    def shown(self, k):
        """How the report names a key entity: a password by its label."""
        return self._label.get(k, k)

    def value(self, typ, v):
        """A typed entity: (typ, value)."""
        typ = str(typ or "").lower()
        if typ in ("ip", "address"):
            return self.address(v)
        if typ in ("account", "user"):
            return self.account(v)
        return self.name(v)

    def token(self, tok):
        """An untyped token of text: an address, else (split at ":", as in user:alice or host:port) an account or a
        name."""
        got = self._tokens.get(tok)
        if got is None:
            if len(self._tokens) >= TOKENS:
                self._tokens.clear()
            got = self._tokens[tok] = frozenset(self._token(tok))
        return got

    def _token(self, tok):
        out = set()
        for part in ([tok] if _ip(tok) is not None else tok.split(":")):
            part = part.strip(".")
            if part:
                out |= self.address(part) if _ip(part) is not None else self.account(part) | self.name(part)
        return out

    def text(self, raw, want=None):
        """The key entities named in an event's text, in any decoded view; stops once `want` (a count) are found."""
        from voyager.analyzers.anomalies import encoded
        out = set()
        for view in encoded.views(str(raw or "")):
            # an encoded run of any kind the shared decoder reads (a %XX escape, an HTML entity, a Base64 blob) is
            # read whole in its decoded view, which is a view of its own and is read the same way (a run a first
            # decode makes counts there): a token touching one here is cut at its edge, never a match (#119)
            runs = []
            for a, b in sorted([m.span() for m in encoded._PCT.finditer(view)]
                               + [m.span() for m in encoded._HTML.finditer(view)]
                               + [m.span(1) for m, *_ in encoded._blobs(view)]):
                if runs and a <= runs[-1][1]:              # merged: disjoint and in order, one pointer over them
                    runs[-1][1] = max(runs[-1][1], b)
                else:
                    runs.append([a, b])
            i = 0
            for m in _TOKEN.finditer(view):
                s, e = m.span()
                while i < len(runs) and runs[i][1] < s:
                    i += 1
                if i < len(runs) and runs[i][0] <= e:
                    continue
                out |= self.token(m.group())
                if want is not None and len(out) >= want:
                    return out
        return out


def _keyed(e, km, hits):
    """The key entities that take part in an episode (KeyEntities): a detection's accounts, addresses, typed entities
    and hosts, then the text of its events (KeyEntities.text, its one reader: never the entities another extractor
    cut from that text, "text_ents"); a change's own value (a change is drift of the key entities: it is theirs
    whatever it names; a password's by its label); a detection's credential rows (a password key whole)."""
    if e["kind"] == "change":
        return set().union(*(km.token(v) | km.credential(v) for v in _split_vals(e["obj"]["f"].get("value")))) \
            if km else set()
    out, every = set(), len(km.keys)
    for r in e.get("creds") or ():
        out |= km.credential(r.get("value"))
    for s in steps_of(e):
        f = s["f"]
        for a in f.get("accounts") or ():
            out |= km.account(a)
        for a in f.get("addresses") or ():
            out |= km.address(a)
        cut = s.get("text_ents") or ()
        for t, v in s.get("ents") or ():
            if (t, v) not in cut:
                out |= km.value(t, v)
        for h in s.get("hosts") or ():
            out |= km.name(h)
    for s in steps_of(e):
        raws = [hits[i].get("raw") for i in s.get("hits") or () if 0 <= i < len(hits)]
        for raw in raws + [r[2] for r in s["f"].get("raw_events") or () if len(r) > 2]:
            if len(out) >= every:
                return out
            out |= km.text(raw, every)
    return out


def _link_timed(timed, spread):
    """Link timed episodes in O(sum |linkable|) for link/also and cross-feed-only scan for corr."""
    n = len(timed)
    srcs = [e["source"] for e in timed]
    feeds = [_feed(e) for e in timed]
    pats = [(e["kind"], e["source"], e["obj"]["f"]["rule"]) for e in timed]
    is_hi = [
        e["kind"] == "change" and bool(e.get("inside")) and any(s["f"].get("sev") == "high" for s in e["inside"])
        for e in timed
    ]

    def _pick(k, j, top2, hi_map, want_max):
        key = srcs[j] if k[0] == "host" else pats[j]
        cand = None
        pair = top2.get(k)
        if pair:
            if pair[0][1] != key:
                cand = pair[0][0]
            elif len(pair) > 1:
                cand = pair[1][0]
        if k[0] != "host" and is_hi[j]:
            hpos = hi_map.get((k, key))
            if hpos is not None and (cand is None or (hpos > cand if want_max else hpos < cand)):
                cand = hpos
        return cand

    def _push(k, j, top2, hi_map):
        key = srcs[j] if k[0] == "host" else pats[j]
        pair = top2.get(k)
        if pair is None:
            top2[k] = [(j, key)]
        elif pair[0][1] == key:
            pair[0] = (j, key)
        else:
            top2[k] = [(j, key), pair[0]]
        if k[0] != "host" and is_hi[j]:
            hi_map[(k, key)] = j

    # 1. Backward link: latest earlier compatible episode via the least-spread shared entity
    top2, hi_map = {}, {}
    for j, e in enumerate(timed):
        best, level = None, None
        for k in sorted(e["linkable"], key=lambda k: (spread[k], k)):
            if level is not None and spread[k] > level:
                break
            cand = _pick(k, j, top2, hi_map, want_max=True)
            if cand is not None:
                if best is None or cand > best:
                    best = cand
                level = spread[k]
        if best is not None:
            o = timed[best]
            e["link"] = {"to": o, "via": _shared(e, o, spread)}
            o["led"].append(e)
        for k in e["linkable"]:
            _push(k, j, top2, hi_map)

    # 2. Forward link for episodes still alone: earliest later compatible episode (sweep backwards, apply in order)
    top2, hi_map, also_pairs = {}, {}, []
    for j in range(n - 1, -1, -1):
        o = timed[j]
        if not o["link"] and not o["led"]:
            nxt = None
            for k in o["linkable"]:
                cand = _pick(k, j, top2, hi_map, want_max=False)
                if cand is not None and (nxt is None or cand < nxt):
                    nxt = cand
            if nxt is not None:
                also_pairs.append((j, nxt))
        for k in o["linkable"]:
            _push(k, j, top2, hi_map)
    for j, nxt in reversed(also_pairs):
        o, e = timed[j], timed[nxt]
        e["also"].append({"to": o, "via": _shared(e, o, spread)})
        o["led"].append(e)

    # 3. R5: cross-feed entity sharing within CORR_GAP (bucketed by feed so same-feed entities are O(1) skipped)
    by_feed = {}
    for j, e in enumerate(timed):
        fd = feeds[j]
        for k in e["linkable"]:
            by_feed.setdefault(k, {}).setdefault(fd, []).append(j)
    for j, a in enumerate(timed):
        fa, lim, near = feeds[j], a["t1"] + CORR_GAP, set()
        for k in a["linkable"]:
            fmap = by_feed[k]
            if len(fmap) <= 1:
                continue
            for fb, hs in fmap.items():
                if fb == fa:
                    continue
                for idx in range(bisect.bisect_right(hs, j), len(hs)):
                    pos = hs[idx]
                    if timed[pos]["t"] > lim:
                        break
                    near.add(pos)
        for i in sorted(near):
            b = timed[i]
            if a["t"] > b["t1"] + CORR_GAP:
                continue
            shared = _shared(a, b, spread)
            if shared:
                a["corr"].append((b, shared[0]))
                b["corr"].append((a, shared[0]))


def build(res, model, keys=None):
    """{"all", "chain", "unlinked", "baseline", "start", "threads", "first", "groups", "unrelated", "keys"}. Each episode:
    {"n", "t", "t1",
    "source", "kind" ("change" | "detection"), "obj" (its change or detection), "inside" (the detections in it),
    "what", "ents" {(typ, lower): shown}, "notes", "drivers", "kinds", "sev", "creds", "link" {"to", "via"} or
    None, "led" (the later episodes linked to it), "also" (an earlier episode
    alone but for it, {"to", "via"}), "corr" [(episode, entity key)], "keyed" (a key entity takes part in it, or there
    are none), "keyed_by" (the key entities that take part in it, as the case names them), "state"
    ("chain" | "unrelated" | "unlinked" | "base"), "cats" (the episode table's filters)}. Sets each finding's "n" to its episode's id."""
    given = list(model.get("keys") or () if keys is None else keys)
    keys = {str(k).lower() for k in given}
    cont, kinds = res.get("windows") or {}, res.get("kinds") or {}
    eps = []
    for w in model["context"]:
        e = _change(w, cont, kinds, keys)
        e["inside"] = []
        e["context"] = []
        eps.append(e)
    for e in eps:
        f = e["obj"]["f"]
        e["t"], e["t1"], e["source"] = f["t0"], f["t1"] if f["t1"] is not None else f["t0"], f["source"]
        e["_base_ents"] = set(e["ents"])
    change_eps = list(eps)
    wide = {id(s) for s in model.get("wide") or []}
    # #18: only the windows holding a detection's time can take it: windows by start, looked up by bisection back to
    # the longest window's length (the same windows, in their own order, as reading all of them)
    by_start = sorted((e["t"], i) for i, e in enumerate(change_eps) if e["t"] is not None)
    starts = [t for t, _ in by_start]
    longest = max((change_eps[i]["t1"] - t for t, i in by_start), default=0)

    def holding(t0):
        lo, hi = bisect.bisect_left(starts, t0 - longest), bisect.bisect_right(starts, t0)
        return [change_eps[i] for i in sorted(i for _, i in by_start[lo:hi]) if change_eps[i]["t1"] >= t0]
    first_hit, first_wide = {}, {}                  # the first detection episode holding an event / of a background rule
    for s in sorted(model["steps"], key=lambda s: (s["f"]["t0"] is None, s["f"]["t0"] or 0)):
        f = s["f"]
        home = None
        near = holding(f["t0"]) if f["t0"] is not None else []
        if f["t0"] is not None:                     # unique compatible change window; ambiguous ties stay separate
            scored = []
            ident = _step_identity(s)
            for e in near:
                sc = _home_score(s, e, ident)
                if sc > 0:
                    scored.append((sc, e))
            if scored:
                best_sc = max(sc for sc, _ in scored)
                winners = [e for sc, e in scored if sc == best_sc]
                if len(winners) == 1:
                    home = winners[0]
        if home is None and f["t0"] is not None:
            # Record entity-less same-source+time overlaps as non-attributed context only.
            for ce in near:
                ce_subj = _split_vals(ce["obj"]["f"].get("value"))
                ce_typed = ce.get("_base_ents") or ()
                if not ce_subj and not ce_typed and ce["source"] == f["source"] and ce["t"] is not None:
                    if ce["t"] <= f["t0"] <= ce["t1"] and not (f.get("t1") is not None and f["t1"] > ce["t1"]):
                        ce["context"].append(s)
        if home is None and s["hits"]:              # the same events as an earlier detection: one activity
            home = min((first_hit[h] for h in s["hits"] if h in first_hit), key=lambda x: x[0], default=(0, None))[1]
        if home is None and id(s) in wide:          # background: one episode of its rule in its source
            home = first_wide.get((f["source"], f["rule"]))
        if home is not None:
            home["inside"].append(s)
            if f["t1"] is not None and home["t1"] is not None and f["t1"] > home["t1"] and home["kind"] != "change":
                home["t1"] = f["t1"]
            for k, v in story._step_ents(s, keys).items():
                home["ents"].setdefault(k, v)
                home["linkable"].add(k)
            continue
        e = _detection(s, keys)
        e.update(inside=[], t=f["t0"], t1=f["t1"] if f["t1"] is not None else f["t0"], source=f["source"])
        for h in s["hits"]:
            first_hit.setdefault(h, (len(eps), e))
        if id(s) in wide:
            first_wide.setdefault((f["source"], f["rule"]), e)
        eps.append(e)
    eps.sort(key=lambda e: (
        e["t"] is None, e["t"] or 0, e["kind"] != "change", e["source"],
        str(e["obj"]["f"].get("rule") or ""), str(e["obj"]["f"].get("value") or ""),
        str(e["obj"]["f"].get("id") or ""),
    ))

    # Finding D1 (14.4 rule applied to drift spikes/busy windows): fold periodic/daily recurring drift
    # changes (>= 3 occurrences of the same rule in one source with no inside detections, spanning >= half
    # the investigation period OR repeating on a ~24h daily rhythm) into ONE baseline episode so daily
    # rhythms never hijack the attack scenario.
    p0, p1 = (res.get("period") or [None, None])[:2]
    _RECUR_DRIFT_RULES = ("timeline.spike", "timeline.busy", "timeline.volume", "timeline.offhours")
    drift_buckets = {}
    for e in eps:
        if (e["kind"] == "change" and not e["inside"] and e["t"] is not None
                and e["obj"]["f"].get("rule") in _RECUR_DRIFT_RULES):
            drift_buckets.setdefault((e["source"], e["obj"]["f"].get("rule")), []).append(e)
    folded_ids = set()
    folded_into = {}
    recurring_ids = set()
    for grp in drift_buckets.values():
        if len(grp) < 3:
            continue
        ts = sorted(e["t"] for e in grp)
        span_s = ts[-1] - ts[0]
        half_period = (p0 is not None and p1 is not None and p1 > p0 and 2 * span_s >= (p1 - p0))
        gaps = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        med_gap = sorted(gaps)[len(gaps) // 2] if gaps else 0
        daily_rhythm = (20 * 3600 <= med_gap <= 28 * 3600)
        if half_period or daily_rhythm:
            keep = grp[0]
            keep["t1"] = max((e["t1"] if e["t1"] is not None else e["t"]) for e in grp)
            keep["recurring_count"] = len(grp)
            keep["what"] = f"{keep['what']} (recurring {len(grp)}x baseline rhythm)"
            recurring_ids.add(id(keep))
            folded_into[id(keep)] = list(grp[1:])
            for dup in grp[1:]:
                folded_ids.add(id(dup))
    if folded_ids:
        eps = [e for e in eps if id(e) not in folded_ids]

    hits, hit_entities = res.get("hits") or (), {}
    for n, e in enumerate(eps, 1):
        e["n"] = f"E{n}"
        e["obj"]["n"] = e["n"]
        for dup in folded_into.get(id(e), ()):
            dup["n"] = e["n"]
            dup["obj"]["n"] = e["n"]
        mine = [e["obj"]] + e["inside"]
        for s in e["inside"]:
            s["n"] = e["n"]
        e["sev"] = min((s["f"].get("sev") or "low" for s in mine), key=lambda x: SEV.get(x, 2))
        if e["kind"] == "change":
            e["creds"] = _window_credentials(e, hits, hit_entities, model.get("cred_labels"))
            e.pop("_base_ents")
        else:
            e["creds"] = _detection_credentials(e, hits, hit_entities)
        e["link"], e["led"], e["corr"], e["also"] = None, [], [], []

    # the one linker: through the most specific shared entity, never through time alone
    # (periodic baseline drift rhythms do not link into the attack chain)
    spread = {}
    for e in eps:
        if id(e) in recurring_ids:
            continue
        for k in e["linkable"]:
            spread[k] = spread.get(k, 0) + 1
    timed = [e for e in eps if e["t"] is not None and id(e) not in recurring_ids]
    _link_timed(timed, spread)

    # the chains: episodes joined by links
    root = {id(e): e for e in eps}

    def find(e):
        while root[id(e)] is not e:
            root[id(e)] = root[id(root[id(e)])]     # halve the path: the same root, found in fewer steps
            e = root[id(e)]
        return e
    for e in eps:
        for lk in ([e["link"]] if e["link"] else []) + e["also"]:
            a, b = find(e), find(lk["to"])
            if a is not b:
                root[id(a)] = b
    groups = {}
    for e in eps:
        if e["link"] or e["led"] or e["also"]:
            groups.setdefault(id(find(e)), []).append(e)
    # Real offensive attack phases (SQLi, CMD/RCE, PowerShell, web shells, persistence, exfil, IDS alerts).
    # Routine logon/privilege checks ("valid"), passive log leaks ("credentials"), and drift spikes ("follow")
    # must NEVER outrank a real attack chain for opening "Most likely scenario" / "How it started".
    # A linked chain that OPENS with an actual attack detection (e.g. SQLi -> CMD -> creds) always beats a group
    # whose opening episode is a bare drift with no attack detection inside it.
    _CORE_ATTACK_PHASES = {"access", "execution", "persistence", "created", "account", "service", "autostart", "task",
                           "cron", "systemd", "ssh_keys", "profile", "linux_persist", "exfil", "c2"}
    _REAL_ATTACK_PHASES = _CORE_ATTACK_PHASES | {"network"}
    _OPEN_ATTACK_PHASES = _CORE_ATTACK_PHASES | {"probing"}
    _SEC_PHASES = _REAL_ATTACK_PHASES | {"credentials", "guessing", "valid"}

    def _group_rank(g):
        g_steps = [s for e in g for s in steps_of(e)]
        first_steps = steps_of(g[0])
        opens_with_attack = any(s.get("phase") in _OPEN_ATTACK_PHASES for s in first_steps)
        opens_with_any_det = any(s.get("phase") in (_OPEN_ATTACK_PHASES | {"network", "credentials", "guessing", "valid"})
                                 for s in first_steps)
        n_core_steps = sum(1 for s in g_steps if s.get("phase") in _CORE_ATTACK_PHASES)
        n_real_steps = sum(1 for s in g_steps if s.get("phase") in _REAL_ATTACK_PHASES)
        n_real_high = sum(1 for s in g_steps if s.get("phase") in _REAL_ATTACK_PHASES and s["f"].get("sev") == "high")
        n_real_phases = len({s.get("phase") for s in g_steps if s.get("phase") in _REAL_ATTACK_PHASES})
        n_sec_high = sum(1 for s in g_steps if s.get("phase") in _SEC_PHASES and s["f"].get("sev") == "high")
        n_det = sum(1 for e in g if steps_of(e))
        return (
            n_real_steps == 0,
            not opens_with_attack,
            n_core_steps == 0,
            n_real_high == 0,
            not opens_with_any_det,
            -n_real_phases,
            -n_real_high,
            -n_sec_high,
            -n_det,
            -len(g),
            g[0]["t"] or 0,
        )

    # R1 (stage F): only a group a key entity takes part in answers how the key entity was compromised
    km = KeyEntities(given, model.get("cred_labels"))
    for e in eps:
        by = _keyed(e, km, hits)
        e["keyed_by"] = sorted({km.shown(k) for k in by})          # a password by its label, never its value
        e["keyed"] = bool(by) or e["kind"] == "change" or not km
    chains, unrelated = [], []
    # the report answers how the key entities were compromised: a group a key entity is named in comes before one
    # only its changes hold (drift naming another value), whatever their detections; within each, the ranking above
    for g in sorted(groups.values(), key=lambda g: (not any(e["keyed_by"] for e in g), _group_rank(g))):
        (chains if any(e["keyed"] for e in g) else unrelated).append(g)
    off = {id(e) for g in unrelated for e in g}
    first = min((g[0]["t"] for g in chains), default=None)
    scenario = {id(e) for e in (chains[0] if chains else [])}
    for e in eps:
        if id(e) in recurring_ids:
            e["state"] = "base"
        elif id(e) in off:
            e["state"] = "unrelated"
        elif e["link"] or e["led"] or e["also"]:
            e["state"] = "chain"
        elif e["t"] is None:
            e["state"] = "unlinked"
        elif e["kind"] == "detection":              # an attack pattern is never buried: only background, never high
            e["state"] = "base" if id(e["obj"]) in wide and e["sev"] != "high" else "unlinked"
        else:                                       # drift before the scenario that shares nothing with it
            e["state"] = "base" if first is not None and e["t"] < first and \
                not any(s["f"].get("sev") == "high" for s in e["inside"]) else "unlinked"
        e["cats"] = [c for c, on in (("chain", id(e) in scenario), ("drift", e["kind"] == "change"),
                                     ("detect", bool(steps_of(e))),
                                     ("unlinked", e["state"] in ("unlinked", "unrelated") and e["sev"] == "high"),
                                     ("base", e["state"] == "base")) if on]
    return {"all": eps, "chain": [e for e in eps if e["state"] == "chain"],
            "unlinked": sorted((e for e in eps if e["state"] == "unlinked"),
                               key=lambda e: (SEV.get(e["sev"], 2), e["t"] is None, e["t"] or 0)),
            "baseline": [e for e in eps if e["state"] == "base"],
            "start": chains[0][0] if chains else None, "threads": [g[0] for g in chains[1:]], "first": first,
            # the linked groups a key entity takes part in, the most likely first: the scenario, then the other linked
            # episodes; the linked groups no key entity takes part in, apart
            "groups": chains, "unrelated": unrelated, "keys": km.keys}
