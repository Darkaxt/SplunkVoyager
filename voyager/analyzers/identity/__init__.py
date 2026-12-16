"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): a typed module (4i) over the identity-provider records
the pull already reads (the App family's sign-in, MFA and session actions). It answers: did an MFA challenge get
denied, and was one accepted after denials; was a session used from addresses other than the one it was opened
from. Windows authentication (logons, tickets, explicit credentials) is told by the logons and Kerberos analysis,
so it is not told again here. Vocabulary after ocsf/ocsf-schema 8f2d17b events/iam/authentication.json and the
identity-provider system pipeline of elastic/integrations 3b8ed43 (see the doc's reuse table)."""
import re

from voyager.analyzers.base import Analyzer

# the step an identity-provider action is (OCSF Authentication activities; event types as the provider pipelines name
# them: "user.authentication.sso", "user.authentication.auth_via_mfa", "token.refresh", "session.reuse", ...)
_MFA = re.compile(r"mfa|multi.?factor|factor|verif|push|otp|challenge", re.I)
_SIGN_IN = re.compile(r"authenticat|sign.?(in|on)|log.?(in|on)|\bsso\b|session.?(start|creat|open)", re.I)
_SESSION = re.compile(r"session|token", re.I)
# an explicit outcome in the record's own words (never inferred from a missing field: no MFA field is not a bypass)
_DENIED = re.compile(r"\b(den(y|ied)|reject(ed)?|declin(e|ed)|refus(e|ed)|fail(s|ed|ure)?)\b", re.I)
_PASSED = re.compile(r"\b(verified|success(ful)?|succeeded|approved|accepted|allowed|passed)\b", re.I)


def _step(action):
    if _MFA.search(action):
        return "mfa"
    if _SIGN_IN.search(action):
        return "sign_in"
    return "session_use" if _SESSION.search(action) else None


def _outcome(f):
    err, msg = f.get("error") or "", f.get("message") or ""
    if _DENIED.search(err) or (not err and _DENIED.search(msg)):
        return "denied"
    if not err and _PASSED.search(msg):
        return "passed"
    return "unknown"


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


class Identity(Analyzer):
    name = "identity"
    title = "Identity, SSO & MFA"
    description = "Sign-ins, MFA challenges and session use of the identity provider"
    listed = False
    consumes = {"app": None}
    keeps = ("authentication", "session_use")

    def observe(self, con, run, r):
        f = r["fields"]
        action = str(f.get("action") or "")
        step = _step(action)
        user = str(f.get("user") or "").strip()
        session = str(f.get("session") or "").strip()
        if step is None or not user and not session:
            return False
        if step != "mfa" and not session:            # a sign-in no finding reads: not kept
            return False
        keys = {"principal": user.lower() or None,
                "session": self.scoped(con, "session", session) if session else None}
        body = {"step": step, "action": action, "outcome": _outcome(f), "client": f.get("client_ip") or None,
                "user": user or None, "idx": r["idx"], "st": r["st"]}
        self.keep(con, run, r, "session_use" if step == "session_use" else "authentication", body, keys, cite=True)
        return True

    def _seen(self, entities_dir):
        """The kept observations once per record: a plain and a decoded copy of one record are one."""
        out = {}
        for o in self.observations(entities_dir):
            k = (o["t"], o["kind"], tuple(sorted(o["keys"].items(), key=lambda kv: kv[0])),
                 tuple(sorted((k, str(v)) for k, v in o["body"].items())))
            out.setdefault(k, o)
        return sorted(out.values(), key=lambda o: (o["t"] is None, o["t"] or 0))

    def findings(self, entities_dir):
        seen = self._seen(entities_dir)
        return self._mfa(seen) + self._sessions(seen)

    @staticmethod
    def _where(rows):
        """idx and st of the log source the rows came from (told in its context), the first one's when several."""
        b = rows[0]["body"]
        return {"idx": b.get("idx") or "", "st": b.get("st") or ""}

    def _mfa(self, seen):
        out, by_user = [], {}
        for o in seen:
            if o["body"]["step"] == "mfa" and o["keys"]["principal"]:
                by_user.setdefault(o["keys"]["principal"], []).append(o)
        for rows in by_user.values():
            who = rows[0]["body"]["user"]
            denied = [o for o in rows if o["body"]["outcome"] == "denied"]
            if not denied:
                continue
            after = next((o for o in rows if o["body"]["outcome"] == "passed" and o["t"] is not None
                          and denied[0]["t"] is not None and o["t"] > denied[0]["t"]), None)
            before = [o for o in denied if after is None or o["t"] is None or o["t"] < after["t"]]
            clients = sorted({o["body"]["client"] for o in before + ([after] if after else []) if o["body"]["client"]})
            if after is not None:
                out.append({"rule": "identity.mfa_after_denials", "severity": "high",
                            "title": f"MFA accepted for {who} after {_plural(len(before), 'denied attempt')}",
                            "t0": before[0]["t"], "t1": after["t"], "count": len(before) + 1, "accounts": [who],
                            "addresses": clients, "criterion": "an MFA challenge accepted after denied ones",
                            "detail": f"{_plural(len(before), 'MFA challenge')} denied, then one accepted "
                                      f"({after['body']['action']})", **self._where(before)})
            else:
                out.append({"rule": "identity.mfa_denied", "severity": "medium", "title": f"MFA denied for {who}",
                            "t0": denied[0]["t"], "t1": denied[-1]["t"], "count": len(denied), "accounts": [who],
                            "addresses": clients, "criterion": "an MFA challenge the provider logged as denied",
                            "detail": f"{_plural(len(denied), 'MFA challenge')} denied, none accepted after",
                            **self._where(denied)})
        return out

    def _sessions(self, seen):
        out, by_session = [], {}
        for o in seen:
            if o["keys"]["session"] and o["body"]["client"]:
                by_session.setdefault(o["keys"]["session"], []).append(o)
        for rows in by_session.values():
            opened = next((o for o in rows if o["body"]["step"] == "sign_in"), rows[0])
            origin = opened["body"]["client"]
            new = [o for o in rows if o["body"]["client"] != origin and (o["t"] is None or opened["t"] is None
                                                                         or o["t"] >= opened["t"])]
            if not new:
                continue
            addrs = list(dict.fromkeys(o["body"]["client"] for o in new))
            who = next((o["body"]["user"] for o in rows if o["body"]["user"]), "an unnamed account")
            out.append({"rule": "identity.session_new_address", "severity": "high",
                        "title": f"Session of {who} used from {len(addrs):,} new addresses"
                                 if len(addrs) > 1 else f"Session of {who} used from a new address",
                        "t0": new[0]["t"], "t1": new[-1]["t"], "count": len(new),
                        "accounts": [who] if who != "an unnamed account" else [], "addresses": [origin] + addrs,
                        "criterion": "one session used from a client address other than the one it was opened from",
                        "detail": f"opened from {origin}, then used from {', '.join(addrs)}", **self._where(new)})
        return out

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Identity()
