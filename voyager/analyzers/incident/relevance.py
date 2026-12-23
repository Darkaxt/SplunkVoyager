"""Which events the report is about.

A case is about the values its user selected. The app adds others by itself (a leaked password, an account a selected
one used) and searches them too, and what comes back is mostly other people's activity on the same servers. An event
is the selected value's own when it names it, or when it holds a password the logs disclose as that account's.
Nothing else ties two events: not a host, an address, a domain or a time they share.

This is decided once, on the events, before anything is built from them: the episodes, credentials, logons and counts
all come from the kept events. The detections left out are counted in one paragraph, and every one stays in the
workbook. A case with no selected value keeps everything."""
from collections import Counter
from pathlib import Path
import re

_PLAIN = re.compile(r"[\w.\-@\\$:]+")
UNRELATED = "unrelated"
ORDINARY = "ordinary activity"
JUDGED = 400_000                                    # events whose answer is kept (about 40 MB)


def selected(ed):
    """The values the user selected, as the case names them (a value the app added by itself is none)."""
    from voyager import common, explicit_accounts
    path = Path(ed) / "case.json"
    case = common.read_json(path, {}) if path.is_file() else {}
    seeds = [{**s, "slug": s.get("slug") or ""} for s in (case or {}).get("seeds") or () if isinstance(s, dict)]
    return [str(v).strip() for v in explicit_accounts._roots({"seeds": seeds}) if str(v).strip()]


def _same_host(a, b):
    """One machine by its short name and its full one; two different full names are two machines."""
    a, b = a.strip().strip(".").casefold(), b.strip().strip(".").casefold()
    return bool(a) and (a == b or (("." in a) != ("." in b) and a.split(".", 1)[0] == b.split(".", 1)[0]))


def _holds(text, value):
    """Whether a text holds a value whole: not as a part of a longer word."""
    i = text.find(value)
    while i >= 0:
        before, after = text[max(i - 1, 0):i], text[i + len(value):i + len(value) + 1]
        if not (before.isalnum() and value[0].isalnum()) and not (after.isalnum() and value[-1].isalnum()):
            return True
        i = text.find(value, i + 1)
    return False


class Selected:
    """The selected values as an event names them, and the passwords the logs disclose as theirs."""

    def __init__(self, values):
        from voyager import cred_seeds
        from voyager.analyzers.incident.episodes import KeyEntities, _account, _ip
        self.values = list(values)
        self.km = KeyEntities(self.values)
        self.hosts = [v for v in self.values if _ip(v) is None and "\\" not in v and "@" not in v]
        self.users = {_account(v)[0] for v in self.values if _ip(v) is None} - {""}
        # a value that is no single word (a path, a phrase, a link, a host with its port) is looked for whole, as it
        # is written or as JSON writes it
        self.phrases = {v: {v.casefold(), v.casefold().replace("\\", "\\\\")} for v in self.values
                        if _ip(v) is None and (":" in v or not _PLAIN.fullmatch(v))}
        self._needles = sorted({v.casefold() for v in self.values} | self.users | {p for f in self.phrases.values() for p in f})
        self._v6 = any(_ip(v) is not None and ":" in v for v in self.values)      # one address, many spellings
        self.accounts = {v for v in self.values if cred_seeds.is_account(v)}
        self.passwords = {}                         # a password disclosed as a selected account's -> the account
        self._judged, self._judged_with = {}, 0     # event -> whether it is a selected value's

    def __bool__(self):
        return bool(self.values)

    def account(self, name, domain=""):
        name, domain = str(name or "").strip(), str(domain or "").strip()
        if domain and domain != "-" and "\\" not in name and "@" not in name:
            name = f"{domain}\\{name}"
        return self.km.account(name)

    def host(self, name):
        return {v for v in self.hosts if _same_host(v, str(name or ""))}

    def typed(self, accounts=(), addresses=(), hosts=()):
        out = set()
        for a in accounts:
            out |= self.account(a)
        for a in addresses:
            out |= self.km.address(a)
        for h in hosts:
            out |= self.host(h) | self.km.address(h)
        return out

    def _elsewhere(self, raw):
        """The user names an event's own account fields give to an account of another domain only."""
        from voyager.analyzers.incident.kerberos import extract_fields
        f, out, mine = extract_fields(raw), set(), set()
        if f["event_id"] == "4740":                 # its target domain is the computer the tries came from
            f["target_domain"] = ""
        for who in ("target", "subject"):
            user = f[f"{who}_account"].strip().casefold()
            if user in self.users:
                (mine if self.account(user, f[f"{who}_domain"]) else out).add(user)
        return out - mine

    def names(self, raw, host=""):
        """The selected values an event names, in any decoded view of its text."""
        from voyager.analyzers.anomalies import encoded
        raw = str(raw or "")
        out = self.host(host) | self.km.address(host)
        low = raw.casefold()
        if not self._v6 and not any(n in low for n in self._needles) and not encoded._might_decode(raw, False):
            return out
        found = self.km.text(raw, len(self.values))
        if found:
            other = self._elsewhere(raw)
            if other:
                from voyager.analyzers.incident.episodes import _account
                found = {v for v in found if _account(v)[0] not in other
                         or (_account(v)[1] and _holds(low, v.casefold()))}
        out |= found
        if self.phrases:
            for view in encoded.views(raw):
                v_low = view.casefold()
                out |= {v for v, forms in self.phrases.items() if any(_holds(v_low, p) for p in forms)}
        return out

    def learn(self, raw, who):
        """The passwords in clear a selected value's event discloses: of an account its own only (a server's logs hold
        everybody's), of an address, a host or a site whichever it holds, as whose it met is what such a case asks."""
        from voyager import cred_seeds
        from voyager.analyzers.incident import creds
        for c in creds.collect_event(raw):
            if not who <= self.accounts or (c.get("account") and self.account(c["account"])):
                verdict, _ = creds.verdict(c["value"], fields=(c["field"],))
                if verdict == creds.CLEAR and cred_seeds.is_password(c["value"], fields=(c["field"],), verd=verdict):
                    self.passwords.setdefault(c["value"], c.get("account") or ", ".join(sorted(who)))

    def uses_password(self, raw):
        """The disclosed password an event holds whole, or None."""
        from voyager.analyzers.anomalies import encoded
        views = list(encoded.views(str(raw or ""))) if self.passwords else ()
        for p in self.passwords:
            if any(p in view and _holds(view, p) for view in views):
                return p
        return None

    def own(self, raw, host=""):
        """Whether an event is a selected value's. Every reader of the store asks it of the same events, so the answer
        is kept (by the event's hash), until another password is learned."""
        if self._judged_with != len(self.passwords):
            self._judged, self._judged_with = {}, len(self.passwords)
        key = hash((host or "", str(raw or "")))
        got = self._judged.get(key)
        if got is None:
            got = bool(self.names(raw, host)) or self.uses_password(raw) is not None
            if len(self._judged) >= JUDGED:
                self._judged.clear()
            self._judged[key] = got
        return got

    def command(self, obs):
        """Whether a command run is: by its user, the account it was given, its machine, or its own text."""
        return bool(self.typed((obs.get("caller"), obs.get("supplied_identity")), hosts=(obs.get("host"),))) \
            or self.own(obs.get("command"))


def auth_event(sel, e):
    """Whether a logon event is a selected value's: its account, its client's address or name, its machine, or whoever
    else it names (the account that used another one's credentials)."""
    from voyager.analyzers.incident import lockout
    return bool(sel.account(e.get("account"), lockout.domain(e))
                or sel.typed((), (e.get("src_ip"),), (e.get("target_host"), e.get("host"), e.get("src_host")))
                or sel.names(e.get("raw")))


def _own_events(sel, hits):
    """{index of a kept event: (why it is kept, the selected values it names)}."""
    why = {}
    for i, h in enumerate(hits):
        who = sel.names(h.get("raw"), h.get("host") or "")
        if who:
            why[i] = "names " + ", ".join(sorted(who)), who
            sel.learn(h.get("raw"), who)
    if sel.passwords:
        for i, h in enumerate(hits):
            if i not in why and (p := sel.uses_password(h.get("raw"))) is not None:
                why[i] = f"uses a password disclosed for {sel.passwords[p]}", set()
    return why


def ordinary(f):
    """Whether a detection only records daily work: a request followed from one service to the next, an administrator's
    logon, a password mistyped before a logon. Each is counted (ordinary_line), never told as a detection."""
    return f["rule"] in ("tracing.chain", "tracing.failure", "secrets.special", "win.privileges") or (
        f["rule"] == "auth.valid" and f.get("sev") == "low")


def _count_ordinary(findings):
    c = {"requests": 0, "failing": 0, "secrets.special": 0, "win.privileges": 0, "hosts": set(), "mistyped": 0}
    for f in findings:
        if f["rule"].startswith("tracing."):
            c["requests"] += 1
            c["failing"] += f["rule"] == "tracing.failure"
        elif f["rule"] in ("secrets.special", "win.privileges"):      # two readings of the same records
            c[f["rule"]] += f.get("count") or 1
            c["hosts"].update(str(h).casefold() for h in f.get("hosts") or ())
        else:
            c["mistyped"] += 1
    return {**c, "hosts": len(c["hosts"]), "admin": max(c.pop("secrets.special"), c.pop("win.privileges"))}


def ordinary_line(res):
    """The one paragraph on the daily work the detections recorded, or ""."""
    c = res.get("ordinary") or {}
    if not c:
        return ""
    from voyager.analyzers.incident.fmt import _plural
    parts = []
    if c["requests"]:
        parts.append(f"{_plural(c['requests'], 'application request')} followed from one service to another"
                     + (f", {c['failing']:,} of them failing" if c["failing"] else ""))
    if c["admin"]:
        parts.append(_plural(c["admin"], "administrator logon")
                     + (f" on {_plural(c['hosts'], 'host')}" if c["hosts"] else ""))
    if c["mistyped"]:
        parts.append(f"{_plural(c['mistyped'], 'logon')} after a few failed ones")
    return ("Ordinary activity, counted here and not told as detections: " + "; ".join(parts)
            + ". The workbook lists every one.")


def _narrow(f, kept, hits):
    """A detection with only its kept events: its count, times and hosts are theirs."""
    ts = [hits[i]["t"] for i in kept if hits[i].get("t") is not None]
    out = {**f, "hits": kept, "count": len(kept), "t0": min(ts, default=None), "t1": max(ts, default=None)}
    if f["rule"] != "ids.alert":
        out["detail"] = "hosts: " + ", ".join(sorted({hits[i]["host"] for i in kept if hits[i].get("host")}))
    return out


def _own_change(sel, f, labels):
    """Whether a change in a searched value's activity is a selected value's: its own, or its password's."""
    for v in str(f.get("value") or "").split(" | "):
        if sel.km.token(v) or any(v.casefold() == x.casefold() for x in sel.values) or v.casefold() in labels:
            return True
    return False


def _reason(sel, f, hits, why, labels):
    """(why a detection is a selected value's or "", the detection to tell)."""
    from voyager.analyzers.incident import episodes
    if episodes.is_change({"f": f}):
        return ("a change in its activity" if _own_change(sel, f, labels) else ""), f
    typed = sel.typed(f.get("accounts") or (), f.get("addresses") or (), f.get("hosts") or ())
    mine = [i for i in f.get("hits") or () if i in why]
    if f["rule"].startswith("net."):
        return "found by a network run the user started", f
    if "own" in f:                                  # a step of the logons knows whose events it is made of
        return (f"names {', '.join(sorted(typed))}" if typed else "one of its own logons") if f["own"] else "", f
    if f.get("module") or not f.get("hits"):        # a finding about its typed entities, not a list of events
        if typed:
            return "names " + ", ".join(sorted(typed)), f
        # one about other people's accounts may only mention a selected account; an address or a host it names is in it
        others = sel.accounts if f.get("accounts") else set()
        for who in [why[i][1] for i in mine] + [sel.names(ev[2], ev[1]) for ev in f.get("raw_events") or ()]:
            if who - others:
                return "names " + ", ".join(sorted(who - others)), f
        return "", f
    if not mine:
        return "", f
    return why[mine[0]][0], f if len(mine) == len(f["hits"]) else _narrow(f, mine, hits)


def _repeat_key(f, hits):
    """What makes two detections of a rule the same thing happening again: the same payload on the same hosts, or the
    same accounts from the same clients on the same hosts."""
    from voyager.analyzers.incident.evidence import isolate
    if f.get("hits"):
        what = frozenset((str(hits[i].get("host") or "").casefold(), isolate(str(hits[i].get("raw") or ""), f["rule"]))
                         for i in f["hits"])
    elif f.get("cat") in ("logon", "kerberos"):
        what = tuple(tuple(sorted({str(x).casefold() for x in f.get(k) or ()})) for k in ("accounts", "addresses", "hosts"))
    else:
        return None
    return f["rule"], f.get("source"), f.get("sev"), f.get("outcome"), what


def _fold(findings, hits):
    """The same thing happening again is one detection, counted, however long the pause between two of them."""
    from voyager.analyzers.incident import episodes
    out, seen = [], {}
    for f in findings:
        k = None if episodes.is_change({"f": f}) or f.get("module") else _repeat_key(f, hits)
        first = seen.get(k) if k is not None else None
        if first is None:
            out.append(f)
            if k is not None:
                seen[k] = len(out) - 1
            continue
        a = out[first]
        times = [t for t in (a["t0"], a["t1"], f["t0"], f["t1"]) if t is not None]
        out[first] = {**a, "hits": sorted({*(a.get("hits") or ()), *(f.get("hits") or ())}),
                      "count": (a.get("count") or 0) + (f.get("count") or 0),
                      "t0": min(times, default=None), "t1": max(times, default=None)}
        if a.get("raw_events") or f.get("raw_events"):
            out[first]["raw_events"] = [*(a.get("raw_events") or ()), *(f.get("raw_events") or ())]
    return out


def apply(ed, res, sel):
    """Leave in res["findings"] what the report is about. res["all_findings"] keeps every detection for the workbook
    (each with "relevance"), res["left_out"] counts the others by kind, res["own_hits"] holds the kept events
    (None: all of them)."""
    from voyager import cred_seeds
    hits, every = res.get("hits") or (), res["findings"]
    res["all_findings"], res["own_hits"], res["left_out"], res["ordinary"] = every, None, {}, {}
    if not sel:
        return _set_ordinary_aside(res)
    why = _own_events(sel, hits)
    labels = {cred_seeds.label(v, ed).casefold() for v in cred_seeds.credential_values(ed) if v in sel.passwords}
    kept, left = [], Counter()
    for f in every:
        reason, own = _reason(sel, f, hits, why, labels)
        f["relevance"] = reason or UNRELATED
        if reason:
            own["relevance"] = reason
            kept.append(own)
        else:
            left[_kind(f)] += 1
    res["findings"] = _fold(kept, hits)
    res["own_hits"] = frozenset(why)
    res["left_out"] = dict(left.most_common())
    res["keys"] = list(sel.values)
    _set_ordinary_aside(res)


def _set_ordinary_aside(res):
    aside = [f for f in res["findings"] if ordinary(f)]
    if not aside:
        return
    res["findings"] = [f for f in res["findings"] if not ordinary(f)]
    res["ordinary"] = _count_ordinary(aside)
    aside = {id(f) for f in aside}
    for f in res["all_findings"]:
        if id(f) in aside:
            f["relevance"] = ORDINARY


def left_out_passwords(res, values):
    """The rows of credentials_found.json for the searched passwords (`values`) that only events the report leaves out
    still hold in clear: what is not told is not gone from the logs, so nothing may drop them for it."""
    from voyager.analyzers.anomalies import encoded
    from voyager.analyzers.incident import creds
    rows = {}
    texts = (h.get("raw") for h in res.get("hits") or ()) if values and res.get("own_hits") is not None else ()
    for raw in map(str, texts):
        # an escaped or encoded text may hold it in another spelling
        if not any(v in raw for v in values) and "\\" not in raw and not encoded._might_decode(raw, False):
            continue
        for c in creds.collect_event(raw, decoded=True):
            if c["value"] in values:
                r = rows.setdefault(c["value"], {"ref": None, "value": c["value"], "account": c.get("account") or "",
                                                 "fields": {}, "left_out": True})
                r["fields"][c["field"]] = None
    for r in rows.values():
        r["fields"] = list(r["fields"])
        r["verdict"], _ = creds.verdict(r["value"], fields=tuple(r["fields"]))
        r["shape"] = creds.shape(r["value"])
        r["cred_type"] = creds.cred_type(r["value"], tuple(r["fields"]), r["verdict"])
    return list(rows.values())


def _kind(f):
    """What a detection left out is counted as, in fixed words: a module's title may name what its events hold."""
    return str(f["rule"]).replace(".", ": ", 1).replace("_", " ") if f.get("module") else str(f.get("title") or f["rule"])


def titles(steps):
    """The detections of these steps by title, in their order. A rule whose titles name what each one found (an address,
    a count) is told once, in its own words, with how many: the cards and the workbook name every one."""
    by = {}
    for s in steps:
        f = s["f"]
        by.setdefault(f["rule"] if f.get("module") else f["title"], []).append(f)
    out = []
    for fs in by.values():
        if len({f["title"] for f in fs}) == 1:
            out.append(fs[0]["title"])
        else:
            out.append(f"{_kind(fs[0])} ({len(fs):,} detections)")
    return list(dict.fromkeys(out))


def left_out_line(res):
    """The one paragraph on the detections that are not about the selected values, or ""."""
    left = res.get("left_out") or {}
    n = sum(left.values())
    if not n:
        return ""
    kinds = ", ".join(f"{title} ({c:,})" for title, c in left.items())
    return (f"{n:,} other detection{'' if n == 1 else 's'} in the same logs {'does' if n == 1 else 'do'} not name "
            f"{' or '.join(map(str, res.get('keys') or ()))} or use a password disclosed for them, so not part of this "
            f"story: {kinds}. The workbook lists every one.")
