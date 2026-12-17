"""Issue #156: cloud.console_signin and cloud.delegation may act as an opening entry mechanism
only on a positive completion (outcome == "success"), including when folded inside an episode.

Drives the real public pipeline (mapper_store.RawSink -> Incident.analyze) on invented fixtures
only (RFC 5737 / RFC 3849 addresses, example.net accounts).
"""
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import incident

T0 = common.to_epoch("2026-10-20T08:00:00Z")
ACTOR = "alice@example.net"
SRC_IP = "198.51.100.25"
FORMS = ("plain", "base64", "url")


def _wire(obj, form):
    raw = json.dumps(obj, separators=(",", ":"))
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    if form == "url":
        return quote(raw, safe="")
    return raw


def _ev(obj, dt, *, form="plain", st="corp:cloud"):
    return {
        "_time": T0 + dt,
        "host": "collector.example.net",
        "sourcetype": st,
        "index": "main",
        "_raw": _wire(obj, form),
    }


def _console_event(outcome_kind):
    base = {
        "class_uid": 6003,
        "time_dt": "2026-10-20T08:00:00Z",
        "actor": {"user": {"name": ACTOR}, "session": {"uid": "sess-156", "is_mfa": False}},
        "api": {"operation": "ConsoleSignIn", "service": {"name": "console.example.net"}},
        "cloud": {"region": "example-west", "account": {"uid": "acct-156"}},
        "src_endpoint": {"ip": SRC_IP},
    }
    if outcome_kind == "success":
        base["status_id"] = 1
        base["api"]["response"] = {"data": {"result": "success"}}
    elif outcome_kind == "failure":
        base["status_id"] = 2
        base["api"]["response"] = {"error": "AccessDenied", "data": {"result": "failure"}}
    elif outcome_kind == "partial":
        base["status"] = "partial"
    elif outcome_kind == "unknown":
        pass
    else:
        raise ValueError(outcome_kind)
    return base


def _delegation_event(outcome_kind):
    base = {
        "class_uid": 6003,
        "time_dt": "2026-10-20T08:00:00Z",
        "actor": {"user": {"name": ACTOR, "type": "RoleSession"}, "session": {"uid": "sess-156", "is_mfa": True}},
        "api": {
            "operation": "AssumeRole",
            "service": {"name": "control.example.net"},
            "request": {"uid": "req-156", "parameters": {"role": "example-admin"}},
        },
        "cloud": {"region": "example-west", "account": {"uid": "acct-156"}},
        "src_endpoint": {"ip": SRC_IP},
        "resources": [{"type": "role", "uid": "role-156", "name": "example-admin"}],
    }
    if outcome_kind == "success":
        base["status_id"] = 1
        base["api"]["response"] = {"data": {"result": "success"}}
    elif outcome_kind == "denied":
        base["status_id"] = 2
        base["api"]["response"] = {"error": "AccessDenied"}
    elif outcome_kind == "partial":
        base["status"] = "partial"
    elif outcome_kind == "unknown":
        pass
    else:
        raise ValueError(outcome_kind)
    return base


def _mailbox_change_event():
    return {
        "CreationTime": "2026-10-20T08:06:00Z",
        "Operation": "SetMailboxRule",
        "UserId": ACTOR,
        "SourceAddress": SRC_IP,
        "Workload": "mail",
        "ObjectId": "mailbox-example-156",
        "OrganizationId": "tenant-example-156",
        "Id": "audit-mail-156",
        "ResultStatus": "Succeeded",
        "Parameters": [{"Name": "Destination", "Value": "forwarding@example.net"}],
    }


class CloudEntryOutcomeTests(unittest.TestCase):
    def _run_incident(self, events):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        (ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": ACTOR, "slug": "alice"}]}),
            encoding="utf-8",
        )
        raw_dir = ed / "seeds" / "01_alice" / "raw" / "a"
        raw_dir.mkdir(parents=True)
        sink = mapper_store.RawSink(ed, raw_dir, {"index": "main", "sourcetype": "corp:cloud"})
        w = {
            "n": 1,
            "earliest": int(min(e["_time"] for e in events) - 60),
            "latest": int(max(e["_time"] for e in events) + 60),
        }
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})
        md = (out / "incident_report.md").read_text(encoding="utf-8")
        html = (out / "incident_report.html").read_text(encoding="utf-8")
        return md, html

    def test_failed_console_signin_not_probable_entry_across_all_forms(self):
        for form in FORMS:
            with self.subTest(form=form):
                md, html = self._run_incident([
                    _ev(_console_event("failure"), 0, form=form),
                    _ev(_mailbox_change_event(), 360, form=form),
                ])
                self.assertNotIn("probable entry point", md.lower())
                self.assertNotIn("probable entry point", html.lower())
                self.assertNotIn("suspected mechanism", md.lower())

    def test_denied_unknown_and_partial_openers_never_probable_entry(self):
        cases = (
            ("delegation-denied", _delegation_event("denied")),
            ("console-unknown", _console_event("unknown")),
            ("console-partial", _console_event("partial")),
            ("delegation-unknown", _delegation_event("unknown")),
            ("delegation-partial", _delegation_event("partial")),
        )
        for label, opener in cases:
            with self.subTest(case=label):
                md, html = self._run_incident([
                    _ev(opener, 0),
                    _ev(_mailbox_change_event(), 360),
                ])
                self.assertNotIn("probable entry point", md.lower())
                self.assertNotIn("probable entry point", html.lower())
                self.assertNotIn("suspected mechanism", md.lower())

    def test_successful_console_signin_and_delegation_positive_controls(self):
        for label, opener in (
            ("console-success", _console_event("success")),
            ("delegation-success", _delegation_event("success")),
        ):
            with self.subTest(case=label):
                md, html = self._run_incident([
                    _ev(opener, 0),
                    _ev(_mailbox_change_event(), 360),
                ])
                self.assertIn("probable entry point", md.lower())
                self.assertIn("probable entry point", html.lower())

    def test_folded_cloud_openers_require_success_outcome(self):
        def _step(rule, outcome, t0, title):
            return {
                "f": {
                    "rule": rule,
                    "outcome": outcome,
                    "t0": t0,
                    "t1": t0,
                    "title": title,
                    "source": "main · corp:cloud",
                    "accounts": [ACTOR],
                    "addresses": [SRC_IP],
                },
                "ents": {("account", ACTOR): ACTOR, ("ip", SRC_IP): SRC_IP},
                "hosts": [],
                "patterns": [],
            }

        follow_step = _step("cloud.saas_change", "success", T0 + 360, f"{ACTOR} ran SetMailboxRule")
        follow_ep = {
            "n": "E2",
            "t": T0 + 360,
            "t1": T0 + 360,
            "kind": "detection",
            "source": "main · corp:cloud",
            "obj": follow_step,
            "inside": [],
            "what": follow_step["f"]["title"],
            "ents": follow_step["ents"],
        }

        for rule in ("cloud.console_signin", "cloud.delegation"):
            for bad_outcome in ("failure", "denied", "unknown", "partial", ""):
                with self.subTest(rule=rule, outcome=bad_outcome):
                    folded = _step(rule, bad_outcome, T0, f"{ACTOR} attempted {rule} ({bad_outcome})")
                    change_ep = {
                        "n": "E1",
                        "t": T0 - 30,
                        "t1": T0 + 30,
                        "kind": "change",
                        "source": "main · corp:cloud",
                        "obj": {"f": {"rule": "timeline.spike", "t0": T0 - 30, "t1": T0 + 30, "title": "Spike"}},
                        "inside": [folded],
                        "what": "a spike",
                        "ents": folded["ents"],
                        "drivers": [],
                        "link": None,
                        "led": [],
                        "also": [],
                    }
                    ep = {"groups": [[change_ep, follow_ep]], "start": change_ep, "all": [change_ep, follow_ep],
                          "threads": [], "keys": [ACTOR]}
                    info = incident.entry_assessment(ep)
                    self.assertIsNone(info["mechanism"])
                    self.assertFalse(info["verified"])
                    self.assertNotIn("probable entry point", incident.how_it_started(ep).lower())

        # Folded [failed, succeeded] inside one change window skips the failure and picks the success.
        bad = _step("cloud.console_signin", "failure", T0, f"{ACTOR} failed to sign in to cloud console")
        good = _step("cloud.console_signin", "success", T0 + 30, f"{ACTOR} signed in to cloud console")
        change_ep = {
            "n": "E1",
            "t": T0 - 30,
            "t1": T0 + 60,
            "kind": "change",
            "source": "main · corp:cloud",
            "obj": {"f": {"rule": "timeline.spike", "t0": T0 - 30, "t1": T0 + 60, "title": "Spike"}},
            "inside": [bad, good],
            "what": "a spike",
            "ents": good["ents"],
            "drivers": [],
            "link": None,
            "led": [],
            "also": [],
        }
        ep = {"groups": [[change_ep, follow_ep]], "start": change_ep, "all": [change_ep, follow_ep],
              "threads": [], "keys": [ACTOR]}
        info = incident.entry_assessment(ep)
        self.assertIs(info["mechanism"], good)
        self.assertTrue(info["verified"])
        self.assertIn("probable entry point", incident.how_it_started(ep).lower())


if __name__ == "__main__":
    unittest.main()
