"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): a typed module (4i) over the identity-provider records
the pull already reads (the App family). It answers: was an MFA challenge denied, and was one accepted after
denials; was a session used, after it was opened, from an address other than the one it was opened from. Windows
authentication (logons, tickets, explicit credentials) is told by the logons and Kerberos analysis, so it is not
told again here. Activities and outcomes are the pinned upstream's, not word guesses: elastic/integrations 3b8ed43
packages/<identity-provider>/data_stream/system (ingest_pipeline/default.yml: the session start and end event
types, event.outcome from outcome.result; the MFA activity of its _dev/test/pipeline samples), after
ocsf/ocsf-schema 8f2d17b events/iam/authentication.json."""
import hashlib
import json

from voyager.analyzers.base import Analyzer

# the provider's event types (eventType) the module reads: an MFA challenge, and a session's start and end
MFA_STEP = "user.authentication.auth_via_mfa"
SESSION_START, SESSION_END = "user.session.start", "user.session.end"
# event.outcome from outcome.result, lower-cased: success or allow is a success, failure or deny a failure, anything
# else (or none) unknown, which never counts as accepted or denied
OUTCOME = {"success": "success", "allow": "success", "failure": "failure", "deny": "failure"}
# one account's MFA challenges in one source more than an hour apart are separate episodes (a time window, not a cap)
EPISODE_GAP = 3600.0


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


class Identity(Analyzer):
    name = "identity"
    title = "Identity, SSO & MFA"
    description = "MFA challenges and session use of the identity provider"
    listed = False
    consumes = {"app": None}
    keeps = ("authentication", "session_use")
    # every record it keeps names the MFA activity or carries a session id (each App session key holds "session")
    prefilter = r"auth_via_mfa|session"
    # the provider's own record shape (the pinned pipeline's eventType and authenticationContext): one of these no
    # family reads (a SAML sign-in, for one) leaves the module's coverage not measured, never a clean zero
    unread_hint = r'authenticationContext|"eventType"\s*:\s*"user\.'

    def observe(self, con, run, r):
        f = r["fields"]
        action = str(f.get("action") or "")
        user = str(f.get("user") or "").strip()
        outcome = OUTCOME.get(str(f.get("outcome") or "").strip().lower(), "unknown")
        session = str(f.get("session") or "").strip()
        if not user or outcome == "unknown" or r["t"] is None:
            return False
        if action == MFA_STEP:
            kind, step = "authentication", "mfa"
        elif session and outcome == "success":                  # a session is opened, ended or used: only successes
            kind = "authentication" if action in (SESSION_START, SESSION_END) else "session_use"
            step = {SESSION_START: "start", SESSION_END: "end"}.get(action, "use")
        else:
            return False
        keys = {"principal": user.lower(), "session": self.scoped(con, "session", session) if session else None}
        body = {"step": step, "action": action, "outcome": outcome, "client": f.get("client_ip") or None, "user": user,
                "idx": r["idx"], "st": r["st"], "rec": _record(r)}
        self.keep(con, run, r, kind, body, keys)                # proof: the pull's own record (eid, ref), no copy
        return True

    def _seen(self, entities_dir):
        """The kept observations once per record: a plain and a decoded copy of one record (the same text read at
        the same time) are one; two records are two."""
        out = {}
        for o in self.observations(entities_dir):
            b = o["body"]
            out.setdefault((b["idx"], b["st"], o["kind"], o["t"], b["rec"]), o)
        return sorted(out.values(), key=lambda o: (o["t"], o["body"]["rec"]))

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
        """Per source, account and episode, in order: each acceptance after denials, and denials none followed."""
        out = []
        rows = [o for o in seen if o["body"]["step"] == "mfa"]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"])):
            pending, last = [], None
            for o in group + [None]:
                if o is None or last is not None and o["t"] - last > EPISODE_GAP:
                    if pending:
                        out.append(self._denied(pending))
                    pending = []
                if o is None:
                    break
                last = o["t"]
                if o["body"]["outcome"] == "failure":
                    pending.append(o)
                elif pending:
                    out.append(self._accepted(pending, o))
                    pending = []
        return out

    @staticmethod
    def _where(o):
        return {"idx": o["body"]["idx"], "st": o["body"]["st"]}

    @staticmethod
    def _clients(rows):
        return sorted({o["body"]["client"] for o in rows if o["body"]["client"]})

    def _accepted(self, denied, after):
        who = after["body"]["user"]
        return {"rule": "identity.mfa_after_denials", "severity": "high",
                "title": f"MFA accepted for {who} after {_plural(len(denied), 'denied attempt')}",
                "t0": denied[0]["t"], "t1": after["t"], "count": len(denied) + 1, "accounts": [who],
                "addresses": self._clients(denied + [after]), "criterion": "an MFA challenge accepted after denied ones",
                "detail": f"{_plural(len(denied), 'MFA challenge')} denied, then one accepted", **self._where(after)}

    def _denied(self, denied):
        who = denied[0]["body"]["user"]
        return {"rule": "identity.mfa_denied", "severity": "medium", "title": f"MFA denied for {who}",
                "t0": denied[0]["t"], "t1": denied[-1]["t"], "count": len(denied), "accounts": [who],
                "addresses": self._clients(denied), "criterion": "an MFA challenge the provider logged as denied",
                "detail": f"{_plural(len(denied), 'MFA challenge')} denied, none accepted after",
                **self._where(denied[0])}

    def _sessions(self, seen):
        """Per source, account and session, in order: uses after its observed open, from another address."""
        out = []
        rows = [o for o in seen if o["keys"]["session"] and o["body"]["step"] in ("start", "end", "use")]
        for group in self._groups(rows, lambda o: (o["body"]["idx"], o["body"]["st"], o["keys"]["principal"],
                                                   o["keys"]["session"])):
            opened, new = None, []
            for o in group:
                step = o["body"]["step"]
                if step == "start":
                    opened = o
                elif step == "end":
                    opened = None
                elif opened is not None and o["t"] > opened["t"] and o["body"]["client"] \
                        and o["body"]["client"] != opened["body"]["client"]:
                    new.append((opened, o))
            if not new:
                continue
            origin = new[0][0]["body"]["client"] or "an unrecorded address"
            addrs = list(dict.fromkeys(o["body"]["client"] for _, o in new))
            who = new[0][1]["body"]["user"]
            out.append({"rule": "identity.session_new_address", "severity": "high",
                        "title": f"Session of {who} used from {len(addrs):,} new addresses"
                                 if len(addrs) > 1 else f"Session of {who} used from a new address",
                        "t0": new[0][1]["t"], "t1": new[-1][1]["t"], "count": len(new), "accounts": [who],
                        "addresses": list(dict.fromkeys([origin] + addrs)),
                        "criterion": "one session used, after it was opened, from a client address other than the "
                                     "one it was opened from",
                        "detail": f"opened from {origin}, then used from {', '.join(addrs)}",
                        **self._where(new[0][1])})
        return out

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
