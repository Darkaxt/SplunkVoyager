"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): a typed module (4i) over the identity-provider records
the pull already reads (the App family). It answers: was an MFA challenge denied, and was one accepted after
denials; was a session used, after it was opened, from an address other than the one it was opened from. Windows
authentication (logons, tickets, explicit credentials) is told by the logons and Kerberos analysis, so it is not
told again here. Activities and outcomes are the pinned upstream's, not word guesses: elastic/integrations 3b8ed43
packages/<identity-provider>/data_stream/system (ingest_pipeline/default.yml: the session start and end event
types, event.outcome from outcome.result; the MFA activity of its _dev/test/pipeline samples), after
ocsf/ocsf-schema 8f2d17b events/iam/authentication.json."""
import hashlib
import ipaddress
import json

from voyager.analyzers.base import Analyzer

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

    def _seen(self, entities_dir):
        """The kept observations once per record, in time and then arrival order: a plain and a decoded copy of
        one record (the same text read at the same time) are one; two records are two."""
        out = {}
        for o in self.observations(entities_dir):
            b = o["body"]
            out.setdefault((b["idx"], b["st"], o["kind"], o["t"], b["rec"]), o)
        return list(out.values())

    def findings(self, entities_dir):
        seen = self._seen(entities_dir)
        return self._mfa(seen) + self._sessions(seen)

    @staticmethod
    def _groups(rows, key):
        out = {}
        for o in rows:
            out.setdefault(key(o), []).append(o)
        return out.values()

    @staticmethod
    def _instants(group):
        """The records of one instant together, in time then arrival order."""
        instants = []
        for o in group:
            if instants and instants[-1][0]["t"] == o["t"]:
                instants[-1].append(o)
            else:
                instants.append([o])
        return instants

    def _mfa(self, seen):
        """Per source, account and episode, in order: the acceptances of one instant after denials (the ones
        strictly before them, and the ones at that very instant said to be at the same time), and denials none
        followed. Every distinct acceptance counts; a plain and a decoded copy of one are one (_seen)."""
        out = []
        rows = [o for o in seen if o["body"]["step"] == "mfa"]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"])):
            instants = self._instants(group)
            pending, last = [], None
            for batch in instants + [None]:
                if batch is None or last is not None and batch[0]["t"] - last > EPISODE_GAP:
                    if pending:
                        out.append(self._denied(pending))
                    pending = []
                if batch is None:
                    break
                last = batch[0]["t"]
                denied = [o for o in batch if o["body"]["outcome"] == "failure"]
                accepted = [o for o in batch if o["body"]["outcome"] == "success"]
                if accepted and (pending or denied):
                    out.append(self._accepted(pending, denied, accepted))
                    pending = []
                elif not accepted:
                    pending += denied
        return out

    @staticmethod
    def _where(o):
        return {"idx": o["body"]["idx"], "st": o["body"]["st"]}

    @staticmethod
    def _clients(rows):
        return sorted({o["body"]["client"] for o in rows if o["body"]["client"]})

    def _accepted(self, before, same, accepted):
        """One finding for the acceptances of one instant: "after" only for denials strictly before them, in the
        title and in the criterion alike (#54)."""
        who, n = accepted[0]["body"]["user"], len(accepted)
        took = "one accepted" if n == 1 else f"{n:,} accepted"
        if not same:
            how = f"after {_plural(len(before), 'denied attempt')}"
            why = "an MFA challenge accepted after denied ones"
            detail = f"{_plural(len(before), 'MFA challenge')} denied, then {took}"
        elif not before:
            how = f"with {_plural(len(same), 'denied attempt')} at the same time"
            why = "an MFA challenge accepted at the same time as denied ones"
            detail = (f"{_plural(len(same), 'MFA challenge')} denied at the same instant as "
                      + ("the accepted one" if n == 1 else took))
        else:
            how = f"after {_plural(len(before), 'denied attempt')}, {len(same):,} more at the same time"
            why = "an MFA challenge accepted after denied ones, with more denied at the same time"
            detail = (f"{_plural(len(before), 'MFA challenge')} denied, then {took} with {len(same):,} more "
                      f"denied at the same instant")
        if n > 1 and (where := self._clients(accepted)):
            detail += f", from {_and(where)}"
        denied = before + same
        times = "" if n == 1 else f" {n:,} times"
        return {"rule": "identity.mfa_after_denials", "severity": "high", "title": f"MFA accepted{times} for {who} {how}",
                "t0": denied[0]["t"], "t1": accepted[-1]["t"], "count": len(denied) + n, "accounts": [who],
                "addresses": self._clients(denied + accepted), "criterion": why, "detail": detail,
                **self._where(accepted[0])}

    def _denied(self, denied):
        who = denied[0]["body"]["user"]
        return {"rule": "identity.mfa_denied", "severity": "medium", "title": f"MFA denied for {who}",
                "t0": denied[0]["t"], "t1": denied[-1]["t"], "count": len(denied), "accounts": [who],
                "addresses": self._clients(denied), "criterion": "an MFA challenge the provider logged as denied",
                "detail": f"{_plural(len(denied), 'MFA challenge')} denied, none accepted after",
                **self._where(denied[0])}

    def _sessions(self, seen):
        """Per source, account and session, in order, each opening its own span (a new start replaces it, an end
        closes it whatever its result): the uses after that opening from an IP address other than its own. A use at
        the very instant of an open or an end is ambiguous whatever the row order: it never supports a claim (#53),
        and neither does an open or a use without an IP address. Marks of one instant that conflict (an open with
        an end, or opens from different origins) have no order to tell them apart: the session has no known origin
        until the next unambiguous open."""
        out = []
        rows = [o for o in seen if o["keys"]["session"] and o["body"]["step"] in ("start", "end", "use")]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"],
                                                   o["keys"]["session"])):
            opened, new = None, []
            for batch in self._instants(group) + [None]:
                marks = [o for o in batch if o["body"]["step"] != "use"] if batch is not None else []
                if batch is None or marks:
                    if new:
                        out.append(self._span(opened, new))
                    new = []                                    # the instant's own uses are ignored
                    starts = [o for o in marks if o["body"]["step"] == "start"]
                    one = len(starts) == len(marks) and len({o["body"]["client"] for o in starts}) == 1
                    opened = starts[-1] if one else None        # only ends, or conflicting marks: no origin
                    continue
                origin = opened["body"]["client"] if opened is not None else None
                new += [o for o in batch if origin and o["body"]["client"] and o["body"]["client"] != origin]
        return out

    def _span(self, opened, new):
        origin = opened["body"]["client"]
        addrs = list(dict.fromkeys(o["body"]["client"] for o in new))
        who = new[0]["body"]["user"]
        return {"rule": "identity.session_new_address", "severity": "high",
                "title": f"Session of {who} used from {len(addrs):,} new addresses"
                         if len(addrs) > 1 else f"Session of {who} used from a new address",
                "t0": new[0]["t"], "t1": new[-1]["t"], "count": len(new), "accounts": [who],
                "addresses": list(dict.fromkeys([origin] + addrs)),
                "criterion": "one session used, after it was opened, from an IP address other than the one it "
                             "was opened from",
                "detail": f"opened from {origin}, then used from {', '.join(addrs)}", **self._where(new[0])}

    def analyze(self, events, out_dir, options):
        return ""


def _record(r):
    """The record's identity: a hash of the text that was read, so a plain and a decoded copy of one record are one
    record and two records are two (a family's own decoding: its fields stand for the text)."""
    view = r["view"]
    text = r["raw"]
    if view.startswith("decoded:") and view[8:].isdigit():
        from voyager.families import base as fbase
        views = list(fbase.shared_views(text))
        n = int(view[8:])
        text = views[n - 1] if n <= len(views) else text
    elif view == "decoded:family":
        text = json.dumps(r["fields"], sort_keys=True, default=str)
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


ANALYZER = Identity()
