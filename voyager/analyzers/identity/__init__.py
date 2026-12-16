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
# the provider's record shape (the pinned pipeline's eventType of a sign-in or session, or its authenticationContext)
SHAPE = r'"eventType"\s*:\s*"user\.(?:authentication|session)\.|authenticationContext'


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _address(v):
    """A client address in one spelling (IPv6 compressed), so equal addresses compare equal; other text as written."""
    v = str(v or "").strip()
    if not v:
        return None
    try:
        return ipaddress.ip_address(v).compressed
    except ValueError:
        return v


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
        return "use" if event and str(f.get("session") or "").strip() else None

    def wants(self, r):
        """Only the provider's identity records are eligible: a reading of another record (an application line
        that mentions a session) is not this module's at all."""
        return super().wants(r) and self._typed(r["fields"]) is not None

    def observe(self, con, run, r):
        f = r["fields"]
        step = self._typed(f)
        user = str(f.get("user") or "").strip()
        outcome = OUTCOME.get(str(f.get("outcome") or "").strip().lower(), "unknown")
        session = str(f.get("session") or "").strip()
        if not user or r["t"] is None or outcome == "unknown" and step != "end":
            return "lacking"                                    # an identity record it cannot tell: never a zero
        if step in ("start", "use") and outcome != "success":   # a failed open or use: no session to follow
            return False
        kind = "session_use" if step == "use" else "authentication"
        keys = {"principal": user.lower(), "session": self.scoped(con, "session", session) if session else None}
        body = {"step": step, "action": str(f.get("event")), "classified_by": "eventType", "outcome": outcome,
                "client": _address(f.get("client_ip")), "user": user, "idx": r["idx"], "st": r["st"],
                "rec": _record(r)}
        self.keep(con, run, r, kind, body, keys)                # proof: the pull's own record (eid, ref), no copy
        return True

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

    def _mfa(self, seen):
        """Per source, account and episode, in order: each acceptance after denials (the ones strictly before it,
        and the ones at its very instant said to be at the same time), and denials none followed."""
        out = []
        rows = [o for o in seen if o["body"]["step"] == "mfa"]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"])):
            instants = []
            for o in group:                                     # records of one instant together, in arrival order
                if instants and instants[-1][0]["t"] == o["t"]:
                    instants[-1].append(o)
                else:
                    instants.append([o])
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
                    out.append(self._accepted(pending, denied, accepted[0]))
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

    def _accepted(self, before, same, after):
        who = after["body"]["user"]
        if not same:
            how = f"after {_plural(len(before), 'denied attempt')}"
            detail = f"{_plural(len(before), 'MFA challenge')} denied, then one accepted"
        elif not before:
            how = f"with {_plural(len(same), 'denied attempt')} at the same time"
            detail = f"{_plural(len(same), 'MFA challenge')} denied at the same instant as the accepted one"
        else:
            how = f"after {_plural(len(before), 'denied attempt')}, {len(same):,} more at the same time"
            detail = (f"{_plural(len(before), 'MFA challenge')} denied, then one accepted with {len(same):,} more "
                      f"denied at the same instant")
        denied = before + same
        return {"rule": "identity.mfa_after_denials", "severity": "high", "title": f"MFA accepted for {who} {how}",
                "t0": denied[0]["t"], "t1": after["t"], "count": len(denied) + 1, "accounts": [who],
                "addresses": self._clients(denied + [after]), "criterion": "an MFA challenge accepted after denied ones",
                "detail": detail, **self._where(after)}

    def _denied(self, denied):
        who = denied[0]["body"]["user"]
        return {"rule": "identity.mfa_denied", "severity": "medium", "title": f"MFA denied for {who}",
                "t0": denied[0]["t"], "t1": denied[-1]["t"], "count": len(denied), "accounts": [who],
                "addresses": self._clients(denied), "criterion": "an MFA challenge the provider logged as denied",
                "detail": f"{_plural(len(denied), 'MFA challenge')} denied, none accepted after",
                **self._where(denied[0])}

    def _sessions(self, seen):
        """Per source, account and session, in order, each opening its own span (a new start replaces it, an end
        closes it whatever its result): the uses after that opening from an address other than its own."""
        out = []
        rows = [o for o in seen if o["keys"]["session"] and o["body"]["step"] in ("start", "end", "use")]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"],
                                                   o["keys"]["session"])):
            opened, new = None, []
            for o in group + [None]:
                step = o["body"]["step"] if o is not None else "end"
                if step in ("start", "end"):
                    if new:
                        out.append(self._span(opened, new))
                    opened, new = (o if step == "start" else None), []
                elif opened is not None and o["t"] > opened["t"] and o["body"]["client"] \
                        and o["body"]["client"] != opened["body"]["client"]:
                    new.append(o)
        return out

    def _span(self, opened, new):
        origin = opened["body"]["client"] or "an unrecorded address"
        addrs = list(dict.fromkeys(o["body"]["client"] for o in new))
        who = new[0]["body"]["user"]
        return {"rule": "identity.session_new_address", "severity": "high",
                "title": f"Session of {who} used from {len(addrs):,} new addresses"
                         if len(addrs) > 1 else f"Session of {who} used from a new address",
                "t0": new[0]["t"], "t1": new[-1]["t"], "count": len(new), "accounts": [who],
                "addresses": list(dict.fromkeys([origin] + addrs)),
                "criterion": "one session used, after it was opened, from a client address other than the one it "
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
