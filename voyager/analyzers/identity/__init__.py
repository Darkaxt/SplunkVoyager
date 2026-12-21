"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): a typed module (4i) over the identity-provider records
the pull already reads (the App family). It answers: was an MFA challenge denied, and was one accepted after
denials; was a session used, after it was opened, from an address other than the one it was opened from. Windows
authentication (logons, tickets, explicit credentials) is told by the logons and Kerberos analysis, so it is not
told again here. Activities and outcomes are the pinned upstream's, not word guesses: elastic/integrations 3b8ed43
packages/<identity-provider>/data_stream/system (ingest_pipeline/default.yml: the session start and end event
types, event.outcome from outcome.result; the MFA activity of its _dev/test/pipeline samples), after
ocsf/ocsf-schema 8f2d17b events/iam/authentication.json."""
import ipaddress
import sqlite3
import tempfile
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record

# the provider's event types (its eventType field) the module reads: an MFA challenge, and a session's start and end
MFA_STEP = "user.authentication.auth_via_mfa"
SESSION_START, SESSION_END = "user.session.start", "user.session.end"
# event.outcome from outcome.result, lower-cased: success or allow is a success, failure or deny a failure, anything
# else (or none) unknown, which never counts as accepted or denied
OUTCOME = {"success": "success", "allow": "success", "failure": "failure", "deny": "failure"}
# one account's MFA challenges in one source more than an hour apart are separate episodes (a time window, not a cap)
EPISODE_GAP = 3600.0
# the provider's record shape: the pinned pipeline's eventType of a sign-in or session, its authenticationContext,
# or an eventType key and a session key (the App family's session names, flat) each present anywhere in the text,
# checked independently, so key order, line breaks and indentation never matter
_SESSION_KEY = r'"session(?:_?id|\.id)?"\s*:'
SHAPE = (r'"eventType"\s*:\s*"user\.(?:authentication|session)\.|authenticationContext'
         rf'|(?s:"eventType"\s*:(?=.*?{_SESSION_KEY})|{_SESSION_KEY}(?=.*?"eventType"\s*:))')


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _address(v):
    """A client IP address in one spelling (IPv6 compressed), so equal addresses compare equal; anything that is not
    an IP address is None: it takes no part in a new-address claim (#53)."""
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return None


def _session(f):
    """The record's session: the provider's own externalSessionId first, a generic session key only without it, so
    a generic key never links records whatever its place (#53)."""
    return str(f.get("external_session") or "").strip() or str(f.get("session") or "").strip()


def _and(items):
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


class Identity(Analyzer):
    name = "identity"
    title = "Identity, SSO & MFA"
    description = "MFA challenges and session use of the identity provider"
    listed = False
    consumes = {"app": None}
    keeps = ("authentication", "session_use")
    # #49: only the provider's record shape is read (a line that only holds a word like "session" is not)
    prefilter = SHAPE
    # a record of that shape no family reads (a SAML sign-in, for one): not measured, never a clean zero
    unread_hint = SHAPE

    @staticmethod
    def _typed(f):
        """The record's step from its structured eventType alone (#52; never another key or a word in the text):
        "mfa", "start", "end", "use" (another event type of a record carrying a session), or None."""
        event = str(f.get("event") or "").strip()
        if event == MFA_STEP:
            return "mfa"
        if event in (SESSION_START, SESSION_END):
            return "start" if event == SESSION_START else "end"
        return "use" if event and _session(f) else None

    def wants(self, r):
        """Only the provider's identity records are eligible: a reading of another record (an application line
        that mentions a session) is not this module's at all."""
        return super().wants(r) and self._typed(r["fields"]) is not None

    def observe(self, con, run, r):
        f = r["fields"]
        step = self._typed(f)
        user = str(f.get("user") or "").strip()
        outcome = OUTCOME.get(str(f.get("outcome") or "").strip().lower(), "unknown")
        session = _session(f)
        if not user or r["t"] is None or outcome == "unknown" and step != "end":
            return "lacking"                                    # an identity record it cannot tell: never a zero
        if step in ("start", "use") and outcome != "success":   # a failed open or use: no session to follow
            return False
        if step != "mfa" and not session:                       # a session step without its session: never a zero
            return "lacking"
        kind = "session_use" if step == "use" else "authentication"
        client = _address(f.get("client_ip"))
        keys = {"principal": user.lower(), "session": self.scoped(con, "session", session) if session else None}
        body = {"step": step, "action": str(f.get("event")), "classified_by": "eventType", "outcome": outcome,
                "client": client, "user": user, "idx": r["idx"], "st": r["st"], "rec": _record(r)}
        self.keep(con, run, r, kind, body, keys)                # proof: the pull's own record (eid, ref), no copy
        # an open or use without an IP address is kept (an open still starts its span) but cannot be told: never a zero
        return "lacking" if step in ("start", "use") and client is None else True

    def _spool_observations(self, db, entities_dir):
        """Stream kept observations into a disk-backed temp SQLite DB, deduplicating plain/decoded copies
        and assigning first-seen group IDs for MFA and session sweeps."""
        db.executescript(
            "PRAGMA temp_store=FILE; PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; PRAGMA cache_size=-4000;"
            "CREATE TABLE mfa_grp(gid INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL,"
            " principal TEXT NOT NULL, UNIQUE(idx, st, principal));"
            "CREATE TABLE sess_grp(gid INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL,"
            " principal TEXT NOT NULL, session TEXT NOT NULL, UNIQUE(idx, st, principal, session));"
            "CREATE TABLE obs(seq INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL, kind TEXT NOT NULL,"
            " t REAL NOT NULL, rec TEXT NOT NULL, step TEXT NOT NULL, outcome TEXT NOT NULL, client TEXT,"
            " user TEXT NOT NULL, mfa_gid INTEGER, sess_gid INTEGER, UNIQUE(idx, st, kind, t, rec));"
            "CREATE INDEX obs_mfa ON obs(mfa_gid, seq) WHERE mfa_gid IS NOT NULL;"
            "CREATE INDEX obs_sess ON obs(sess_gid, seq) WHERE sess_gid IS NOT NULL;"
        )
        for o in self.observations(entities_dir):
            b, k = o["body"], o["keys"]
            idx, st, step = b["idx"], b["st"], b["step"]
            pr, sess = k["principal"] or "", k["session"]
            mfa_gid = None
            sess_gid = None
            if step == "mfa":
                cur = db.execute("INSERT OR IGNORE INTO mfa_grp(idx, st, principal) VALUES (?,?,?)", (idx, st, pr))
                mfa_gid = (cur.lastrowid if cur.rowcount == 1 else
                           db.execute("SELECT gid FROM mfa_grp WHERE idx=? AND st=? AND principal=?",
                                      (idx, st, pr)).fetchone()[0])
            elif sess and step in ("start", "end", "use"):
                cur = db.execute("INSERT OR IGNORE INTO sess_grp(idx, st, principal, session) VALUES (?,?,?,?)",
                                 (idx, st, pr, sess))
                sess_gid = (cur.lastrowid if cur.rowcount == 1 else
                            db.execute("SELECT gid FROM sess_grp WHERE idx=? AND st=? AND principal=? AND session=?",
                                       (idx, st, pr, sess)).fetchone()[0])
            db.execute(
                "INSERT OR IGNORE INTO obs(idx, st, kind, t, rec, step, outcome, client, user, mfa_gid, sess_gid)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (idx, st, o["kind"], o["t"], b["rec"], step, b["outcome"], b["client"], b["user"], mfa_gid, sess_gid),
            )
        db.commit()

    def findings(self, entities_dir):
        with tempfile.TemporaryDirectory(prefix="sv-identity-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "work.db"))
            try:
                self._spool_observations(db, entities_dir)
                return self._mfa_db(db) + self._sessions_db(db)
            finally:
                db.close()

    def _mfa_db(self, db):
        """Stream MFA observations per (source, account) in first-seen group order, keeping only running
        episode counters instead of all observations."""
        out = []
        cur_gid, pending, last_t = None, None, None
        batch_t, batch_den_n, batch_den_c, batch_acc_n, batch_acc_c = None, 0, set(), 0, set()
        batch_user, batch_idx, batch_st = "", "", ""

        def flush_batch():
            nonlocal pending, last_t, batch_t, batch_den_n, batch_den_c, batch_acc_n, batch_acc_c
            if batch_t is None:
                return
            if last_t is not None and batch_t - last_t > EPISODE_GAP:
                if pending is not None:
                    out.append(self._denied_acc(pending))
                    pending = None
            last_t = batch_t
            if batch_acc_n and (pending is not None or batch_den_n):
                out.append(self._accepted_acc(pending, batch_t, batch_den_n, batch_den_c,
                                              batch_acc_n, batch_acc_c, batch_user, batch_idx, batch_st))
                pending = None
            elif not batch_acc_n and batch_den_n:
                if pending is None:
                    pending = {"user": batch_user, "idx": batch_idx, "st": batch_st,
                               "t0": batch_t, "t1": batch_t, "n": batch_den_n, "clients": set(batch_den_c)}
                else:
                    pending["t1"] = batch_t
                    pending["n"] += batch_den_n
                    pending["clients"].update(batch_den_c)
            batch_t, batch_den_n, batch_den_c, batch_acc_n, batch_acc_c = None, 0, set(), 0, set()

        for gid, t, outcome, client, user, idx, st in db.execute(
            "SELECT mfa_gid, t, outcome, client, user, idx, st FROM obs WHERE mfa_gid IS NOT NULL ORDER BY mfa_gid, seq"
        ):
            if gid != cur_gid:
                flush_batch()
                if pending is not None:
                    out.append(self._denied_acc(pending))
                    pending = None
                cur_gid, last_t = gid, None
            elif batch_t is not None and t != batch_t:
                flush_batch()
            if batch_t is None:
                batch_t, batch_user, batch_idx, batch_st = t, user, idx, st
            if outcome == "failure":
                batch_den_n += 1
                if client:
                    batch_den_c.add(client)
            elif outcome == "success":
                batch_acc_n += 1
                if client:
                    batch_acc_c.add(client)
        flush_batch()
        if pending is not None:
            out.append(self._denied_acc(pending))
        return out

    @staticmethod
    def _accepted_acc(before, t, same_n, same_c, acc_n, acc_c, who, idx, st):
        before_n = before["n"] if before is not None else 0
        took = "one accepted" if acc_n == 1 else f"{acc_n:,} accepted"
        if not same_n:
            how = f"after {_plural(before_n, 'denied attempt')}"
            why = "an MFA challenge accepted after denied ones"
            detail = f"{_plural(before_n, 'MFA challenge')} denied, then {took}"
        elif not before_n:
            how = f"with {_plural(same_n, 'denied attempt')} at the same time"
            why = "an MFA challenge accepted at the same time as denied ones"
            detail = (f"{_plural(same_n, 'MFA challenge')} denied at the same instant as "
                      + ("the accepted one" if acc_n == 1 else took))
        else:
            how = f"after {_plural(before_n, 'denied attempt')}, {same_n:,} more at the same time"
            why = "an MFA challenge accepted after denied ones, with more denied at the same time"
            detail = (f"{_plural(before_n, 'MFA challenge')} denied, then {took} with {same_n:,} more "
                      f"denied at the same instant")
        if acc_n > 1 and acc_c:
            detail += f", from {_and(sorted(acc_c))}"
        all_c = set(same_c) | set(acc_c)
        if before is not None:
            all_c.update(before["clients"])
        t0 = before["t0"] if before is not None else t
        times = "" if acc_n == 1 else f" {acc_n:,} times"
        return {"rule": "identity.mfa_after_denials", "severity": "high", "title": f"MFA accepted{times} for {who} {how}",
                "t0": t0, "t1": t, "count": before_n + same_n + acc_n, "accounts": [who],
                "addresses": sorted(all_c), "criterion": why, "detail": detail, "idx": idx, "st": st}

    @staticmethod
    def _denied_acc(p):
        return {"rule": "identity.mfa_denied", "severity": "medium", "title": f"MFA denied for {p['user']}",
                "t0": p["t0"], "t1": p["t1"], "count": p["n"], "accounts": [p["user"]],
                "addresses": sorted(p["clients"]), "criterion": "an MFA challenge the provider logged as denied",
                "detail": f"{_plural(p['n'], 'MFA challenge')} denied, none accepted after",
                "idx": p["idx"], "st": p["st"]}

    def _sessions_db(self, db):
        """Stream session observations per (source, account, session) in first-seen group order."""
        out = []
        cur_gid, origin, span = None, None, None
        batch_t, batch_marks, batch_uses = None, [], []

        def flush_batch():
            nonlocal origin, span, batch_t, batch_marks, batch_uses
            if batch_t is None:
                return
            if batch_marks:
                if span is not None:
                    out.append(self._span_acc(origin, span))
                    span = None
                starts = [c for s, c in batch_marks if s == "start"]
                one = len(starts) == len(batch_marks) and len(set(starts)) == 1
                origin = starts[-1] if one else None
            elif origin:
                for c, user, idx, st in batch_uses:
                    if c and c != origin:
                        if span is None:
                            span = {"user": user, "idx": idx, "st": st, "t0": batch_t, "t1": batch_t,
                                    "n": 1, "addrs": {c: None}}
                        else:
                            span["t1"] = batch_t
                            span["n"] += 1
                            span["addrs"][c] = None
            batch_t, batch_marks, batch_uses = None, [], []

        for gid, t, step, client, user, idx, st in db.execute(
            "SELECT sess_gid, t, step, client, user, idx, st FROM obs WHERE sess_gid IS NOT NULL ORDER BY sess_gid, seq"
        ):
            if gid != cur_gid:
                flush_batch()
                if span is not None:
                    out.append(self._span_acc(origin, span))
                    span = None
                cur_gid, origin = gid, None
            elif batch_t is not None and t != batch_t:
                flush_batch()
            if batch_t is None:
                batch_t = t
            if step != "use":
                batch_marks.append((step, client))
            else:
                batch_uses.append((client, user, idx, st))
        flush_batch()
        if span is not None:
            out.append(self._span_acc(origin, span))
        return out

    @staticmethod
    def _span_acc(origin, span):
        addrs = list(span["addrs"])
        who = span["user"]
        return {"rule": "identity.session_new_address", "severity": "high",
                "title": f"Session of {who} used from {len(addrs):,} new addresses"
                         if len(addrs) > 1 else f"Session of {who} used from a new address",
                "t0": span["t0"], "t1": span["t1"], "count": span["n"], "accounts": [who],
                "addresses": list(dict.fromkeys([origin] + addrs)),
                "criterion": "one session used, after it was opened, from an IP address other than the one it "
                             "was opened from",
                "detail": f"opened from {origin}, then used from {', '.join(addrs)}",
                "idx": span["idx"], "st": span["st"]}

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Identity()
