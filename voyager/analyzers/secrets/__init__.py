"""Module 3, Secrets & Privileged Access (docs/modules/secrets.md): a typed module (4i) over the records the pull
already reads (the App and Windows families). It answers: who read or changed which secret in a secrets store's audit,
did it finish, and from where, and with which sign-in; who was refused; who granted a role or added a member to a
group; who logged on with special privileges and which. Secrets are named by their mount only and counted by masked
reference; no path, value, lease id or accessor is shown or kept. Commands run as another account (sudo, su) are
Module 4's (Linux & Unix Execution) and are not told here.

Semantics are the pinned upstreams': elastic/integrations 3b8ed43 (the secrets-store audit ingest pipeline: request.id
as the event id, request.operation as the action, remote_address as the source, an error as the failure; packages/
system security standard.yml: 4672 PrivilegeList, 4728/4732 MemberName/MemberSid apart from the group), ocsf/
ocsf-schema 8f2d17b events/iam/{entity_management,authorize_session,group_management,role_management}.json
(read/list/create/update/delete of an entity, special privileges assigned to a session, a member added to a group,
roles assigned)."""
import hashlib
import ipaddress
import re
import urllib.parse
from bisect import bisect_left
from collections import Counter, defaultdict

from voyager import common
from voyager.analyzers.base import Analyzer, record_text

# one actor's operations in one source more than an hour apart are separate episodes (a time window, not a cap)
EPISODE_GAP = 3600.0
# the store's operations as the audit names them, by what they do to a secret
READS = {"read": "read", "list": "listed", "lease": "leased", "renew": "renewed"}
CHANGES = {"create": "created", "update": "updated", "rotate": "rotated", "delete": "deleted", "revoke": "revoked"}
_SPECIAL_EID = "4672"
_ELEVATED_LOGON = "4624"
_GROUP_EIDS = ("4728", "4732", "4756")
_ELEVATED = ("yes", "%%1842")
# Windows' own service and machine principals log special privileges at every logon: not a person using rights
_MACHINE = re.compile(r"^(?:system|local service|network service|anonymous logon|(?:dwm|umfd)-\d+|.*\$)$", re.I)
_DENIED = re.compile(r"denied|forbidden|permission", re.I)
_CN = re.compile(r"\s*CN=((?:[^,\\]|\\.)+),", re.I)
_SEP = "\x1f"
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
# a grant's own result word saying it did not happen
_REFUSED = frozenset({"failure", "fail", "failed", "denied", "deny", "rejected", "reject"})


def _q(key):
    """A JSON key as written, also escaped inside a wrapper's text."""
    return rf'\\?"{key}\\?"\s*:\s*'


_PHASE = _q("type") + r'\\?"(?:request|response)\\?"'
_OPERATION = _q("operation")
# the end of a key and the start of its value however the record is written: JSON (also escaped in a wrapper, compact or
# indented), key=value, or an XML element's name attribute and its text
_KEY_END = r"""(?:\\?["'])?\s*[:=>]?\s*(?:\\?["'])?\s*"""
# the record shapes the module reads, each a combination of keys checked independently of their order: a store
# audit's phase with its operation; an event key naming a grant; a Windows special-privileges, elevated-logon or
# group-member event
SHAPE = "|".join((
    rf"(?s:{_PHASE}(?=.*?{_OPERATION})|{_OPERATION}(?=.*?{_PHASE}))",
    r'\\?"\w*(?:event|operation|action|category)(?:_?type|_?name)?\\?"\s*:\s*\\?"[^"\\]*(?:grant|assign)',
    rf"(?:EventCode|EventID|event_id){_KEY_END}(?:4672|4728|4732|4756)\b|<EventID[^>]*>(?:4672|4728|4732|4756)<",
    rf"ElevatedToken{_KEY_END}(?:Yes|%%1842)",
))


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _address(v):
    """A valid IP address in one spelling, else None (it takes no part in a claim)."""
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return None


def _text(f, k):
    return str(f.get(k) or "").strip()


def _record_key(r):
    """The record's identity in this module: where it was logged and the text read, so a plain and a decoded copy of
    one record are one and the same text from two hosts is two. The shared text-only key stays as it is (#65)."""
    text = _SEP.join((r["idx"], r["st"], r["host"], record_text(r)))
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _native(f, r):
    """The record's own time when it logs one (an audit's ISO time), else the event's."""
    v = f.get("time")
    t = common.to_epoch(v) if v not in (None, "") else None
    return t if t is not None and t > 1e8 else r["t"]


def _audit_time(f, src, r):
    """A store audit's own time (inside a wrapper, the inner record's), else the event's: never a wrapper's own time
    field (a collector's clock)."""
    v = f.get("audit_time") if src.get("audit_time") == "text: audit record" else None
    t = common.to_epoch(v) if v else None
    return t if t is not None and t > 1e8 else r["t"]


def _cn(name):
    """A directory name's own account name (its first CN); a distinguished name without one is no name (the SID
    stands for it); a plain name as logged."""
    m = _CN.match(name)
    return m[1].strip() if m else None if "=" in name else name


def _store_path(path):
    """A secret's path as the store names it: no query or fragment, its transport escaping undone once. None when
    that is not plain: a malformed escape, or one still escaped after it (escaped twice)."""
    p = re.split(r"[?#]", str(path or "").strip(), maxsplit=1)[0]
    if "%" in p:
        if _BAD_ESCAPE.search(p):
            return None
        try:
            p = urllib.parse.unquote(p, errors="strict")
        except UnicodeDecodeError:
            return None
        if "%" in p:
            return None
    return p.lstrip("/") or None


def _mount(path):
    """What a person may read of a secret's (plain) path: its mount, the first segment when one plainly is (a name
    followed by a slash), never the rest; else None, and the secret is told without one."""
    head, sep, _ = (path or "").partition("/")
    return head + "/" if sep and _SEGMENT.fullmatch(head) else None


class Secrets(Analyzer):
    name = "secrets"
    title = "Secrets & Privileged Access"
    description = "secret reads and changes, role and group grants, and special-privilege logons"
    listed = False
    consumes = {"app": None, "windows": None}
    keeps = ("store_op", "privilege")
    prefilter = SHAPE
    unread_hint = SHAPE
    lacking = "without the actor, time, operation or party the module needs"

    @staticmethod
    def _typed(r):
        """"store", "grant" or "special" from the reading's own typed fields (the family's record reading, never a
        word in the text), or None."""
        f, src = r["fields"], r["src"]
        if r["family"] == "app":
            if src.get("audit_phase") == "text: audit record" and _text(f, "audit_phase") in ("request", "response"):
                return "store"
            if any(src.get(k) == "text: audit record" for k in ("role", "target_account")):
                return "grant"
            return None
        eid = _text(f, "event_id")
        if eid == _SPECIAL_EID or eid == _ELEVATED_LOGON and _text(f, "elevated_token").lower() in _ELEVATED:
            return "special"
        return "grant" if eid in _GROUP_EIDS else None

    def wants(self, r):
        return super().wants(r) and self._typed(r) is not None

    def observe(self, con, run, r):
        kind, f = self._typed(r), r["fields"]
        t = _audit_time(f, r["src"], r) if kind == "store" else _native(f, r)
        if t is None:
            return "lacking"
        base = {"idx": r["idx"], "st": r["st"], "rec": _record_key(r)}
        if kind == "store":
            return self._store(con, run, r, f, t, base)
        host = _text(f, "computer") or str(r["host"] or "").strip() or None
        session = ""
        if kind == "grant":
            if r["family"] == "app":
                actor, party, member, how = _text(f, "user"), _text(f, "role"), _text(f, "target_account"), "role"
            else:
                actor, party, how = _text(f, "subject_account"), _text(f, "target_account"), "group"
                member = _cn(_text(f, "member_name")) or _text(f, "member_sid")
            if not party or not member:
                return "lacking"                     # a grant without what or to whom: never a zero
            # a grant its record says failed or was refused did not happen; with no actor logged it is an unknown
            # actor's, never the grantee's own
            refused = bool(_text(f, "error")) or _text(f, "outcome").lower() in _REFUSED
            body = {"step": "grant", "how": how, "actor": actor, "party": party, "member": member, "host": host,
                    "refused": refused, "client": _address(f.get("client_ip")), "t": t, **base}
        else:
            special = _text(f, "event_id") == _SPECIAL_EID
            actor = _text(f, "subject_account" if special else "target_account")
            if not actor:
                return "lacking"
            if _MACHINE.match(actor):
                return False                         # the system's own principal: no person used rights here
            body = {"step": "special", "actor": actor, "host": host, "t": t, "elevated": not special,
                    "privileges": sorted(set(_text(f, "privileges").split())) if special else [], **base}
            session = _text(f, "subject_logon_id" if special else "target_logon_id")
        # a logon id names a session on its host only: kept masked, scoped by source and host
        ref = self.scoped(con, "session", _SEP.join((r["idx"], r["st"], host or "", session))) if session else None
        self.keep(con, run, r, "privilege", body, {"principal": body["actor"].lower(), "session": ref})
        return True

    def _store(self, con, run, r, f, t, base):
        # the store's own request path alone (a request URI is the transport's, never the secret's); told by its
        # plain mount only
        actor, op, raw = _text(f, "user"), _text(f, "action").lower(), _text(f, "store_path")
        if not actor or not op or not raw:
            return "lacking"                         # an audit record it cannot tell: never a zero
        path = _store_path(raw)
        login = bool(path) and path.startswith("auth/") and path.rstrip("/").endswith("/login")
        rid, accessor, lease = _text(f, "request_id"), _text(f, "accessor"), _text(f, "lease_id")
        outcome = _text(f, "outcome") if _text(f, "outcome") in ("success", "failure") else None
        scope = (r["idx"], r["st"])

        def ref(kind, value):
            return self.scoped(con, kind, _SEP.join((*scope, value))) if value else None

        body = {"step": "login" if login else "op", "phase": _text(f, "audit_phase"), "op": op, "outcome": outcome,
                "denied": outcome == "failure" and bool(_DENIED.search(_text(f, "error"))),
                "method": (_text(f, "auth_method") or None) if login else None, "mount": _mount(path),
                "client": _address(f.get("client_ip")), "actor": actor, "t": t, "lease": ref("lease", lease), **base}
        keys = {"principal": actor.lower(), "session": ref("session", accessor), "request": ref("request", rid),
                "object": ref("object", path or raw)}
        self.keep(con, run, r, "store_op", body, keys)
        return True

    def _seen(self, entities_dir):
        """The kept observations once per event: a plain and a decoded copy of one record are one; as many times as
        the most any one event occurs, so two identical rows stay two, each with its occurrence number and the pull's
        references of every copy (its proof)."""
        groups = {}
        for o in self.observations(entities_dir):
            g = groups.setdefault((o["kind"], o["body"]["rec"], o["body"]["t"]),
                                  {"o": o, "events": Counter(), "refs": set()})
            g["events"][o["eid"]] += 1
            g["refs"].add((o["eid"].hex(), o["ref"].hex() if o["ref"] else ""))
        out = []
        for g in groups.values():
            o = dict(g["o"], refs=tuple(sorted(g["refs"])))
            out += [dict(o, occ=k) for k in range(max(g["events"].values()))]
        return sorted(out, key=lambda o: (o["body"]["t"], o["kind"], o["body"]["rec"], o["occ"]))

    def findings(self, entities_dir):
        seen = self._seen(entities_dir)
        return (self._store_findings([o for o in seen if o["kind"] == "store_op"])
                + self._privilege_findings([o for o in seen if o["kind"] == "privilege"]))

    # -- the store -------------------------------------------------------------------------------------------------

    @staticmethod
    def _operations(rows):
        """One operation per request: a request and its responses (the same source and request id, whatever their
        order) are one, with the responses' outcome; a request with none logged has no outcome. A record without a
        request id is an operation of its own, each occurrence apart. An operation's success time is its earliest
        successful response (a request's own time is not when it succeeded)."""
        by, out = defaultdict(list), []
        for o in rows:
            if o["keys"]["request"]:
                by[(o["body"]["idx"], o["body"]["st"], o["keys"]["request"])].append(o)
            else:
                out.append([o])
        out += by.values()
        ops = []
        for recs in out:
            outcomes = {o["body"]["outcome"] for o in recs if o["body"]["outcome"]}
            outcome = "failure" if "failure" in outcomes else "success" if outcomes else None
            first = min(recs, key=lambda o: (o["body"]["t"], o["body"]["rec"], o["occ"]))
            ops.append({"t": first["body"]["t"], "first": first, "b": first["body"], "recs": recs,
                        "object": first["keys"]["object"], "mount": first["body"]["mount"], "support": [],
                        "lease": next((o["body"]["lease"] for o in recs if o["body"]["lease"]), None),
                        "outcome": outcome, "denied": any(o["body"]["denied"] for o in recs),
                        "ok": min(o["body"]["t"] for o in recs if o["body"]["outcome"] == "success")
                        if outcome == "success" else None,
                        "session": next((o["keys"]["session"] for o in recs if o["keys"]["session"]), None)})
        return sorted(ops, key=lambda p: (p["t"], p["b"]["rec"], p["first"]["occ"]))

    @staticmethod
    def _earlier(rows, t):
        """The latest of rows (sorted (time, ...) tuples) strictly before t, else None: an instant's tie is no link."""
        i = bisect_left(rows, (t,)) - 1 if rows else -1
        return rows[i] if i >= 0 else None

    def _store_findings(self, rows):
        ops = self._operations(rows)
        # support groups: the records a link rests on, each group built once (a lease operation's records; the
        # sign-ins of one session at one instant), referenced by id and expanded once per finding
        support = []
        # the successful sign-ins by session (the token's masked accessor), one summary per instant: (time, the method
        # (None when they disagree: which one is not known), the client ("" unless they agree), its support group), in
        # time order; and the leases taken, in time order; an operation finds the latest strictly before it by bisection
        ties, leases = defaultdict(lambda: defaultdict(list)), defaultdict(list)
        for i, p in enumerate(ops):
            b = p["b"]
            if p["ok"] is None:
                continue
            if b["step"] == "login" and p["session"] and b["method"]:
                ties[(b["idx"], b["st"], p["session"])][p["ok"]].append(p)
            elif p["lease"] and b["op"] == "lease":
                support.append(p["recs"])
                leases[p["lease"]].append((p["ok"], i, len(support) - 1))
        logins = {}
        for key, by_t in ties.items():
            logins[key] = []
            for t in sorted(by_t):
                same = by_t[t]
                methods, clients = {q["b"]["method"] for q in same}, {q["b"]["client"] or "" for q in same}
                support.append([o for q in same for o in q["recs"]])
                logins[key].append((t, methods.pop() if len(methods) == 1 else None,
                                    clients.pop() if len(clients) == 1 else "", len(support) - 1))
        for v in leases.values():
            v.sort()
        for p in ops:
            b = p["b"]
            # a lease's renewal or revocation is of the secret it was taken on before it: that secret and its mount,
            # with the lease's records as its support; without one (or without a lease id) the secret is not known:
            # no mount, and never an identity from its path (the store's lease endpoint, not a secret)
            if b["op"] in ("renew", "revoke"):
                src = self._earlier(leases.get(p["lease"]), p["t"]) if p["lease"] else None
                if src is not None:
                    taken = ops[src[1]]
                    p.update(object=taken["object"], mount=taken["mount"], support=[src[2]])
                else:
                    p.update(object=("lease", p["lease"]) if p["lease"] else ("unknown", b["rec"], p["first"]["occ"]),
                             mount=None)
            got = self._earlier(logins.get((b["idx"], b["st"], p["session"])), p["t"]) if p["session"] else None
            p["signed_in"] = got[1:3] if got and got[1] else None
            if p["signed_in"]:
                p["support"] = p["support"] + [got[3]]
        groups = defaultdict(list)
        for p in ops:
            b = p["b"]
            cls = (None if b["step"] == "login" else "denied" if p["outcome"] == "failure"
                   else "change" if b["op"] in CHANGES else "read" if b["op"] in READS else None)
            if cls is not None:
                groups[(b["idx"], b["st"], p["first"]["keys"]["principal"], cls)].append(p)
        out = []
        for (idx, st, _, cls), ps in sorted(groups.items()):
            episode = []
            for p in ps + [None]:
                if episode and (p is None or p["t"] - episode[-1]["t"] > EPISODE_GAP):
                    out.append(self._store_finding(idx, st, cls, episode, support))
                    episode = []
                if p is not None:
                    episode.append(p)
        return out

    @staticmethod
    def _where(ps):
        """Where the operations' secrets are: " under" their mounts when every one is known, ", N under" them when
        only some are, nothing when none is (a path that is not plainly a mount is withheld, never shown in part)."""
        objects = {p["object"] for p in ps}
        known = {p["object"]: p["mount"] for p in ps if p["mount"]}
        if not known:
            return ""
        mounts = _and(sorted(set(known.values())))
        return f" under {mounts}" if len(known) == len(objects) else f", {len(known):,} under {mounts}"

    def _store_finding(self, idx, st, cls, ps, support):
        actor = ps[0]["b"]["actor"]
        done = [p for p in ps if p["outcome"] == "success"]
        pending = [p for p in ps if p["outcome"] is None]

        def secrets(group):
            return _plural(len({p["object"] for p in group}), "secret")
        parts = []
        if cls == "denied":
            for op in sorted({p["b"]["op"] for p in ps}):
                mine = [p for p in ps if p["b"]["op"] == op]
                parts.append(f"{op} {'denied' if all(p['denied'] for p in mine) else 'failed'} "
                             f"{_plural(len(mine), 'time')}")
        else:
            for op, word in (READS if cls == "read" else CHANGES).items():
                if n := sum(1 for p in done if p["b"]["op"] == op):
                    parts.append(f"{word} {n:,}")
        if pending:                                 # never counted as done: apart, with where they were asked
            parts.append(f"{_plural(len(pending), 'request')} with no response logged"
                         + (self._where(pending) if done else ""))
        clients = sorted({p["b"]["client"] for p in ps if p["b"]["client"]})
        if clients:
            parts.append(f"from {_and(clients)}")
        for method, client in sorted({p["signed_in"] for p in ps if p["signed_in"]}):
            parts.append(f"signed in with {method}" + (f" from {client}" if client else ""))
        if cls == "read":
            rule, sev = "secrets.read", "low"
            told = done or pending
            verb = "read" if all(p["b"]["op"] == "read" for p in told) else "access" if not done else "accessed"
            title = (f"{actor} {verb} {secrets(done)}{self._where(done)}" if done
                     else f"{actor} asked to {verb} {secrets(pending)}{self._where(pending)}, no response")
            why = "a secret read, listed, leased or renewed in a secrets store's audit"
        elif cls == "change":
            rule, sev = "secrets.change", "medium"
            title = (f"{actor} changed {secrets(done)}{self._where(done)}" if done
                     else f"{actor} asked to change {secrets(pending)}{self._where(pending)}, no response")
            why = "a secret created, updated, rotated, deleted or revoked in a secrets store's audit"
        else:
            rule, sev = "secrets.denied", "medium"
            title = (f"{actor} was {'denied' if all(p['denied'] for p in ps) else 'refused'} on "
                     f"{secrets(ps)}{self._where(ps)}")
            why = "a secrets store operation that its audit logged as failed"
        return {"rule": rule, "severity": sev, "title": title, "t0": ps[0]["t"], "t1": ps[-1]["t"],
                "count": len(ps), "accounts": [actor], "addresses": clients, "criterion": why,
                "detail": "; ".join(parts), "idx": idx, "st": st,
                "proof": _proof("secrets-store audit records",
                                [o for p in ps for o in p["recs"]]
                                + [o for g in dict.fromkeys(g for p in ps for g in p["support"]) for o in support[g]])}

    # -- privileges ------------------------------------------------------------------------------------------------

    def _privilege_findings(self, rows):
        groups = defaultdict(list)
        for o in rows:
            b = o["body"]
            key = ((b["how"], b["party"].lower(), b["member"].lower(), b["refused"]) if b["step"] == "grant"
                   else ("special",))
            groups[(b["idx"], b["st"], b["host"] or "", o["keys"]["principal"]) + key].append(o)
        out = []
        for _, os_ in sorted(groups.items()):
            episode = []
            for o in os_ + [None]:
                if episode and (o is None or o["body"]["t"] - episode[-1]["body"]["t"] > EPISODE_GAP):
                    out.append(self._privilege_finding(episode))
                    episode = []
                if o is not None:
                    episode.append(o)
        return out

    @staticmethod
    def _privilege_finding(rows):
        b = rows[0]["body"]
        actor, host, n = b["actor"], b["host"], len(rows)
        on = f" on {host}" if host else ""
        if b["step"] == "grant":
            what, who = f"{b['how']} {b['party']}", actor or "an unknown actor"
            if b["refused"]:
                title = f"{who} was refused granting {what} to {b['member']}{on if b['how'] == 'group' else ''}"
                detail = f"{what} refused to {b['member']}" + ("" if n == 1 else f" {n:,} times")
            else:
                title = (f"{who} granted {what} to {b['member']}" if b["how"] == "role"
                         else f"{who} added {b['member']} to {what}{on}")
                detail = f"{what} granted to {b['member']} by {who}" + ("" if n == 1 else f" {n:,} times")
            rule, sev, accounts = "secrets.grant", "medium" if b["refused"] else "high", [actor, b["member"]]
            why = "a role or group granted to an account (role management, group membership)"
            what_rec = "role and group grant records"
        else:
            privs = sorted({p for o in rows for p in o["body"]["privileges"]})
            elevated = any(o["body"]["elevated"] for o in rows)
            # a session's special-privileges record and its elevated logon are one logon: logons by session, each
            # record without one apart; the count stays the records'
            logons = len({o["keys"]["session"] for o in rows if o["keys"]["session"]}) + sum(
                1 for o in rows if not o["keys"]["session"])
            title = f"{actor} logged on with special privileges{on}"
            rule, sev, accounts = "secrets.special", "low", [actor]
            why = "a logon assigned special privileges or an elevated token"
            detail = "; ".join(x for x in (", ".join(privs), "an elevated token" if elevated else "",
                                           f"{logons:,} logons" if logons > 1 else "") if x)
            what_rec = "special-privilege logon records"
        clients = sorted({o["body"].get("client") for o in rows if o["body"].get("client")})
        return {"rule": rule, "severity": sev, "title": title, "t0": rows[0]["body"]["t"],
                "t1": rows[-1]["body"]["t"], "count": n, "accounts": list(dict.fromkeys(a for a in accounts if a)),
                "hosts": [host] if host else [], "addresses": clients, "criterion": why, "detail": detail,
                "idx": b["idx"], "st": b["st"], "proof": _proof(what_rec, rows)}

    def analyze(self, events, out_dir, options):
        return ""


def _proof(what, rows):
    """The records a finding rests on, by source: the pull's references of each, their count and time span; no raw
    text and no host."""
    by = {}
    for o in rows:
        b = o["body"]
        g = by.setdefault((b["idx"], b["st"]), {"recs": set(), "times": [], "refs": set()})
        g["recs"].add((b["rec"], b["t"], o["occ"]))
        g["times"].append(b["t"])
        g["refs"].update(o["refs"])
    return [{"what": what, "source": f"{idx} · {st}" if idx and st else (st or idx), "count": len(g["recs"]),
             "t0": min(g["times"]), "t1": max(g["times"]),
             "records": [{"eid": e, "ref": r} for e, r in sorted(g["refs"]) if r]}
            for (idx, st), g in sorted(by.items())]


ANALYZER = Secrets()
