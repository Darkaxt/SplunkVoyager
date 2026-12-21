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
import json
import re
import sqlite3
import tempfile
import urllib.parse
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path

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

    def _spool_observations(self, db, entities_dir):
        """Stream kept observations into a disk-backed temp SQLite DB, deduplicating plain/decoded copies
        so findings never hold all observations resident in Python memory."""
        db.executescript(
            "PRAGMA temp_store=FILE; PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; PRAGMA cache_size=-4000;"
            "CREATE TABLE obs(oid INTEGER PRIMARY KEY, kind TEXT NOT NULL, rec TEXT NOT NULL, t REAL NOT NULL,"
            " idx TEXT NOT NULL, st TEXT NOT NULL, principal TEXT, session TEXT, request TEXT, obj TEXT,"
            " body TEXT NOT NULL, UNIQUE(kind, rec, t));"
            "CREATE TABLE evt(oid INTEGER NOT NULL, eid BLOB NOT NULL, n INTEGER NOT NULL,"
            " PRIMARY KEY(oid, eid)) WITHOUT ROWID;"
            "CREATE TABLE prf(oid INTEGER NOT NULL, eid TEXT NOT NULL, ref TEXT NOT NULL,"
            " PRIMARY KEY(oid, eid, ref)) WITHOUT ROWID;"
            "CREATE TABLE priv_idx(oid INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL, host TEXT NOT NULL,"
            " principal TEXT NOT NULL, step_ord INTEGER NOT NULL, how TEXT NOT NULL, party_l TEXT NOT NULL,"
            " member_l TEXT NOT NULL, refused INTEGER NOT NULL, t REAL NOT NULL, rec TEXT NOT NULL);"
            "CREATE INDEX obs_store_req ON obs(idx, st, request, t, rec) WHERE kind = 'store_op';"
            "CREATE INDEX priv_idx_ord ON priv_idx(idx, st, host, principal, step_ord, how, party_l, member_l,"
            " refused, t, rec);"
        )
        for o in self.observations(entities_dir):
            b, k = o["body"], o["keys"]
            kind, rec, t = o["kind"], b["rec"], b["t"]
            cur = db.execute(
                "INSERT OR IGNORE INTO obs(kind, rec, t, idx, st, principal, session, request, obj, body)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (kind, rec, t, b["idx"], b["st"], k["principal"], k["session"], k["request"], k["object"],
                 json.dumps(b, sort_keys=True)),
            )
            if cur.rowcount == 1:
                oid = cur.lastrowid
                if kind == "privilege":
                    is_grant = b["step"] == "grant"
                    db.execute(
                        "INSERT INTO priv_idx VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (oid, b["idx"], b["st"], b["host"] or "", k["principal"] or "",
                         0 if is_grant else 1,
                         b["how"] if is_grant else "",
                         b["party"].lower() if is_grant else "",
                         b["member"].lower() if is_grant else "",
                         int(bool(b["refused"])) if is_grant else 0,
                         t, rec),
                    )
            else:
                oid = db.execute(
                    "SELECT oid FROM obs WHERE kind=? AND rec=? AND t=?", (kind, rec, t)
                ).fetchone()[0]
            db.execute(
                "INSERT INTO evt(oid, eid, n) VALUES (?,?,1) ON CONFLICT(oid, eid) DO UPDATE SET n = n + 1",
                (oid, o["eid"]),
            )
            db.execute(
                "INSERT OR IGNORE INTO prf(oid, eid, ref) VALUES (?,?,?)",
                (oid, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
            )
        db.commit()

    def findings(self, entities_dir):
        with tempfile.TemporaryDirectory(prefix="sv-secrets-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "work.db"))
            try:
                self._spool_observations(db, entities_dir)
                return self._store_findings_db(db) + self._privilege_findings_db(db)
            finally:
                db.close()

    # -- the store -------------------------------------------------------------------------------------------------

    @staticmethod
    def _build_store_ops_db(db):
        """Materialize grouped store operations into a temp SQLite table, streaming by (idx, st, request)."""
        db.executescript(
            "CREATE TABLE store_ops(op_id INTEGER PRIMARY KEY, t REAL NOT NULL, rec TEXT NOT NULL, occ INTEGER NOT NULL,"
            " idx TEXT NOT NULL, st TEXT NOT NULL, principal TEXT NOT NULL, actor TEXT NOT NULL, step TEXT NOT NULL,"
            " op TEXT NOT NULL, cls TEXT, outcome TEXT, denied INTEGER NOT NULL, ok REAL, session TEXT, lease TEXT,"
            " obj TEXT, mount TEXT, method TEXT, client TEXT, recs_json TEXT NOT NULL);"
            "CREATE INDEX store_ops_ord ON store_ops(idx, st, principal, cls, t, rec, occ) WHERE cls IS NOT NULL;"
            "CREATE INDEX store_ops_time ON store_ops(t, rec, occ);"
        )

        def emit(recs):
            outcomes = {r["b"]["outcome"] for r in recs if r["b"]["outcome"]}
            outcome = "failure" if "failure" in outcomes else "success" if outcomes else None
            first = min(recs, key=lambda r: (r["b"]["t"], r["b"]["rec"], r["occ"]))
            fb = first["b"]
            cls = (None if fb["step"] == "login" else "denied" if outcome == "failure"
                   else "change" if fb["op"] in CHANGES else "read" if fb["op"] in READS else None)
            ok = min(r["b"]["t"] for r in recs if r["b"]["outcome"] == "success") if outcome == "success" else None
            lease = next((r["b"]["lease"] for r in recs if r["b"]["lease"]), None)
            sess = next((r["session"] for r in recs if r["session"]), None)
            db.execute(
                "INSERT INTO store_ops(t, rec, occ, idx, st, principal, actor, step, op, cls, outcome, denied, ok,"
                " session, lease, obj, mount, method, client, recs_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fb["t"], fb["rec"], first["occ"], fb["idx"], fb["st"], first["principal"] or "", fb["actor"],
                 fb["step"], fb["op"], cls, outcome, int(any(r["b"]["denied"] for r in recs)), ok, sess, lease,
                 first["obj"], fb["mount"], fb["method"], fb["client"],
                 json.dumps([[r["oid"], r["occ"]] for r in recs])),
            )

        cur_key, batch = None, []
        for oid, idx, st, pr, se, rq, ob, body_s, max_n in db.execute(
            "SELECT o.oid, o.idx, o.st, o.principal, o.session, o.request, o.obj, o.body,"
            " (SELECT max(e.n) FROM evt e WHERE e.oid = o.oid) "
            "FROM obs o WHERE o.kind = 'store_op' ORDER BY o.idx, o.st, o.request, o.t, o.rec"
        ):
            b = json.loads(body_s)
            if rq is None:
                if batch:
                    emit(batch)
                    cur_key, batch = None, []
                for occ in range(max_n or 1):
                    emit([{"oid": oid, "occ": occ, "b": b, "principal": pr, "session": se, "obj": ob}])
                continue
            rk = (idx, st, rq)
            if cur_key is not None and rk != cur_key:
                emit(batch)
                batch = []
            cur_key = rk
            for occ in range(max_n or 1):
                batch.append({"oid": oid, "occ": occ, "b": b, "principal": pr, "session": se, "obj": ob})
        if batch:
            emit(batch)
        db.commit()

    @staticmethod
    def _earlier(rows, t):
        """The latest of rows (sorted (time, ...) tuples) strictly before t, else None: an instant's tie is no link."""
        i = bisect_left(rows, (t,)) - 1 if rows else -1
        return rows[i] if i >= 0 else None

    def _store_findings_db(self, db):
        self._build_store_ops_db(db)
        ties, leases = defaultdict(lambda: defaultdict(list)), defaultdict(list)
        support = []
        for seq_i, (idx, st, step, op, ok, sess, lease, obj, mount, method, client, recs_j) in enumerate(db.execute(
            "SELECT idx, st, step, op, ok, session, lease, obj, mount, method, client, recs_json "
            "FROM store_ops ORDER BY t, rec, occ"
        )):
            if ok is None:
                continue
            if step == "login" and sess and method:
                ties[(idx, st, sess)][ok].append((method, client or "", json.loads(recs_j)))
            elif lease and op == "lease":
                support.append(json.loads(recs_j))
                leases[lease].append((ok, seq_i, obj, mount, len(support) - 1))
        logins = {}
        for key, by_t in ties.items():
            logins[key] = []
            for t in sorted(by_t):
                same = by_t[t]
                methods, clients = {m for m, _, _ in same}, {c for _, c, _ in same}
                support.append([pair for _, _, pairs in same for pair in pairs])
                logins[key].append((t, methods.pop() if len(methods) == 1 else None,
                                    clients.pop() if len(clients) == 1 else "", len(support) - 1))
        for v in leases.values():
            v.sort()

        out = []
        cur_gk, ep = None, None
        for (t, rec, occ, idx, st, pr, actor, op, cls, outcome, denied, sess, lease, obj, mount, client,
             recs_j) in db.execute(
            "SELECT t, rec, occ, idx, st, principal, actor, op, cls, outcome, denied, session, lease, obj, mount,"
            " client, recs_json FROM store_ops WHERE cls IS NOT NULL ORDER BY idx, st, principal, cls, t, rec, occ"
        ):
            sup_ids = []
            if op in ("renew", "revoke"):
                src = self._earlier(leases.get(lease), t) if lease else None
                if src is not None:
                    obj, mount = src[2], src[3]
                    sup_ids.append(src[4])
                else:
                    obj, mount = (("lease", lease) if lease else ("unknown", rec, occ)), None
            got = self._earlier(logins.get((idx, st, sess)), t) if sess else None
            signed_in = got[1:3] if got and got[1] else None
            if signed_in:
                sup_ids.append(got[3])
            gk = (idx, st, pr, cls)
            if ep is not None and (gk != cur_gk or t - ep["t1"] > EPISODE_GAP):
                out.append(self._store_finding_from_ep(db, ep, support))
                ep = None
            cur_gk = gk
            if ep is None:
                ep = {"idx": idx, "st": st, "cls": cls, "actor": actor, "t0": t, "t1": t, "count": 0,
                      "done_ops": defaultdict(int), "done_objs": set(), "done_mounts": {},
                      "pend_count": 0, "pend_objs": set(), "pend_mounts": {}, "pend_ops": set(),
                      "den_ops": defaultdict(int), "den_all_denied": defaultdict(lambda: True),
                      "all_objs": set(), "all_mounts": {}, "all_ops": set(),
                      "clients": set(), "signed_ins": set(), "proof_pairs": set(), "sup_ids": set()}
            ep["t1"] = t
            ep["count"] += 1
            ep["all_objs"].add(obj)
            if mount:
                ep["all_mounts"][obj] = mount
            ep["all_ops"].add(op)
            if cls == "denied":
                ep["den_ops"][op] += 1
                if not denied:
                    ep["den_all_denied"][op] = False
            elif outcome == "success":
                ep["done_ops"][op] += 1
                ep["done_objs"].add(obj)
                if mount:
                    ep["done_mounts"][obj] = mount
            elif outcome is None:
                ep["pend_count"] += 1
                ep["pend_objs"].add(obj)
                if mount:
                    ep["pend_mounts"][obj] = mount
                ep["pend_ops"].add(op)
            if client:
                ep["clients"].add(client)
            if signed_in:
                ep["signed_ins"].add(signed_in)
            for oid, rocc in json.loads(recs_j):
                ep["proof_pairs"].add((oid, rocc))
            ep["sup_ids"].update(sup_ids)
        if ep is not None:
            out.append(self._store_finding_from_ep(db, ep, support))
        return out

    @staticmethod
    def _where_sets(objects, known):
        if not known:
            return ""
        mounts = _and(sorted(set(known.values())))
        return f" under {mounts}" if len(known) == len(objects) else f", {len(known):,} under {mounts}"

    def _store_finding_from_ep(self, db, ep, support):
        idx, st, cls, actor = ep["idx"], ep["st"], ep["cls"], ep["actor"]
        done_n = sum(ep["done_ops"].values())
        parts = []
        if cls == "denied":
            for op in sorted(ep["den_ops"]):
                parts.append(f"{op} {'denied' if ep['den_all_denied'][op] else 'failed'} "
                             f"{_plural(ep['den_ops'][op], 'time')}")
        else:
            for op, word in (READS if cls == "read" else CHANGES).items():
                if n := ep["done_ops"].get(op, 0):
                    parts.append(f"{word} {n:,}")
        if ep["pend_count"]:
            parts.append(f"{_plural(ep['pend_count'], 'request')} with no response logged"
                         + (self._where_sets(ep["pend_objs"], ep["pend_mounts"]) if done_n else ""))
        clients = sorted(ep["clients"])
        if clients:
            parts.append(f"from {_and(clients)}")
        for method, client in sorted(ep["signed_ins"]):
            parts.append(f"signed in with {method}" + (f" from {client}" if client else ""))
        if cls == "read":
            rule, sev = "secrets.read", "low"
            ops_set = set(ep["done_ops"]) if done_n else ep["pend_ops"]
            verb = "read" if ops_set == {"read"} else "access" if not done_n else "accessed"
            title = (f"{actor} {verb} {_plural(len(ep['done_objs']), 'secret')}"
                     f"{self._where_sets(ep['done_objs'], ep['done_mounts'])}" if done_n
                     else f"{actor} asked to {verb} {_plural(len(ep['pend_objs']), 'secret')}"
                          f"{self._where_sets(ep['pend_objs'], ep['pend_mounts'])}, no response")
            why = "a secret read, listed, leased or renewed in a secrets store's audit"
        elif cls == "change":
            rule, sev = "secrets.change", "medium"
            title = (f"{actor} changed {_plural(len(ep['done_objs']), 'secret')}"
                     f"{self._where_sets(ep['done_objs'], ep['done_mounts'])}" if done_n
                     else f"{actor} asked to change {_plural(len(ep['pend_objs']), 'secret')}"
                          f"{self._where_sets(ep['pend_objs'], ep['pend_mounts'])}, no response")
            why = "a secret created, updated, rotated, deleted or revoked in a secrets store's audit"
        else:
            rule, sev = "secrets.denied", "medium"
            all_den = all(ep["den_all_denied"][op] for op in ep["den_ops"])
            title = (f"{actor} was {'denied' if all_den else 'refused'} on "
                     f"{_plural(len(ep['all_objs']), 'secret')}{self._where_sets(ep['all_objs'], ep['all_mounts'])}")
            why = "a secrets store operation that its audit logged as failed"
        pairs = set(ep["proof_pairs"])
        for gid in ep["sup_ids"]:
            for oid, rocc in support[gid]:
                pairs.add((oid, rocc))
        return {"rule": rule, "severity": sev, "title": title, "t0": ep["t0"], "t1": ep["t1"],
                "count": ep["count"], "accounts": [actor], "addresses": clients, "criterion": why,
                "detail": "; ".join(parts), "idx": idx, "st": st,
                "proof": _proof("secrets-store audit records", _proof_rows(db, pairs))}

    # -- privileges ------------------------------------------------------------------------------------------------

    def _privilege_findings_db(self, db):
        out = []
        cur_gk, ep = None, None
        for oid, idx, st, host, pr, step_ord, how, party_l, member_l, refused, t, rec, sess, body_s, max_n in db.execute(
            "SELECT p.oid, p.idx, p.st, p.host, p.principal, p.step_ord, p.how, p.party_l, p.member_l, p.refused,"
            " p.t, p.rec, o.session, o.body, (SELECT max(e.n) FROM evt e WHERE e.oid = p.oid) "
            "FROM priv_idx p JOIN obs o ON o.oid = p.oid "
            "ORDER BY p.idx, p.st, p.host, p.principal, p.step_ord, p.how, p.party_l, p.member_l, p.refused, p.t, p.rec"
        ):
            b = json.loads(body_s)
            gk = (idx, st, host, pr, step_ord, how, party_l, member_l, refused)
            for occ in range(max_n or 1):
                if ep is not None and (gk != cur_gk or t - ep["t1"] > EPISODE_GAP):
                    out.append(self._privilege_finding_from_ep(db, ep))
                    ep = None
                cur_gk = gk
                if ep is None:
                    ep = {"b0": b, "t0": t, "t1": t, "count": 0, "privs": set(), "elevated": False,
                          "sessions": set(), "no_sess": 0, "clients": set(), "proof_pairs": set()}
                ep["t1"] = t
                ep["count"] += 1
                if b["step"] == "special":
                    ep["privs"].update(b["privileges"])
                    if b["elevated"]:
                        ep["elevated"] = True
                    if sess:
                        ep["sessions"].add(sess)
                    else:
                        ep["no_sess"] += 1
                if b.get("client"):
                    ep["clients"].add(b["client"])
                ep["proof_pairs"].add((oid, occ))
        if ep is not None:
            out.append(self._privilege_finding_from_ep(db, ep))
        return out

    @staticmethod
    def _privilege_finding_from_ep(db, ep):
        b = ep["b0"]
        actor, host, n = b["actor"], b["host"], ep["count"]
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
            privs = sorted(ep["privs"])
            logons = len(ep["sessions"]) + ep["no_sess"]
            title = f"{actor} logged on with special privileges{on}"
            rule, sev, accounts = "secrets.special", "low", [actor]
            why = "a logon assigned special privileges or an elevated token"
            detail = "; ".join(x for x in (", ".join(privs), "an elevated token" if ep["elevated"] else "",
                                           f"{logons:,} logons" if logons > 1 else "") if x)
            what_rec = "special-privilege logon records"
        clients = sorted(ep["clients"])
        return {"rule": rule, "severity": sev, "title": title, "t0": ep["t0"], "t1": ep["t1"],
                "count": n, "accounts": list(dict.fromkeys(a for a in accounts if a)),
                "hosts": [host] if host else [], "addresses": clients, "criterion": why, "detail": detail,
                "idx": b["idx"], "st": b["st"], "proof": _proof(what_rec, _proof_rows(db, ep["proof_pairs"]))}

    def analyze(self, events, out_dir, options):
        return ""


def _proof_rows(db, pairs):
    """Resolve (oid, occ) pairs from the temp SQLite spool into compact proof tuples."""
    oid_meta = {}
    out = []
    for oid, occ in pairs:
        meta = oid_meta.get(oid)
        if meta is None:
            idx, st, rec, t = db.execute("SELECT idx, st, rec, t FROM obs WHERE oid = ?", (oid,)).fetchone()
            refs = [tuple(r) for r in db.execute("SELECT eid, ref FROM prf WHERE oid = ?", (oid,))]
            meta = oid_meta[oid] = (idx, st, rec, t, refs)
        out.append((*meta, occ))
    return out


def _proof(what, rows):
    """The records a finding rests on, by source: the pull's references of each, their count and time span; no raw
    text and no host."""
    by = {}
    for row in rows:
        if isinstance(row, dict):
            b = row["body"]
            idx, st, rec, t, refs, occ = b["idx"], b["st"], b["rec"], b["t"], row["refs"], row["occ"]
        else:
            idx, st, rec, t, refs, occ = row
        g = by.setdefault((idx, st), {"recs": set(), "t0": None, "t1": None, "refs": set()})
        g["recs"].add((rec, t, occ))
        g["t0"] = t if g["t0"] is None or t < g["t0"] else g["t0"]
        g["t1"] = t if g["t1"] is None or t > g["t1"] else g["t1"]
        g["refs"].update(refs)
    return [{"what": what, "source": f"{idx} · {st}" if idx and st else (st or idx), "count": len(g["recs"]),
             "t0": g["t0"], "t1": g["t1"],
             "records": [{"eid": e, "ref": r} for e, r in sorted(g["refs"]) if r]}
            for (idx, st), g in sorted(by.items())]


ANALYZER = Secrets()
