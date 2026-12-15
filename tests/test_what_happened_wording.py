"""What happened names an attack only when one is established, and never calls the key entity independent of
activity it takes part in. Invented values only."""
import unittest

from voyager.analyzers.incident import workspace

T = 1790000000.0
KEY = "alice.example"


def change(n, t, rule, value, inside=(), source="web · access"):
    return {"n": n, "t": t, "t1": t + 3600, "kind": "change", "source": source, "what": "a change", "ents": {},
            "inside": list(inside), "sev": "medium",
            "obj": {"f": {"title": "Event spike", "rule": rule, "value": value, "source": source, "t0": t, "t1": t}}}


def large_response():
    return {"f": {"title": "Large response", "rule": "web.large", "sev": "medium", "cat": "web",
                  "source": "web · access", "t0": T + 7200, "t1": T + 7200}, "hosts": ["web-02.example"], "hits": set()}


def narrative(verdict="unknown", lead=None, eps=None):
    eps = eps or [change("E10", T, "timeline.new", KEY),
                  change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
    ep = {"groups": [eps], "start": eps[0], "all": eps, "unlinked": [], "baseline": []}
    snap = {"keys": [KEY], "assessment": {"chains": {"anchor": KEY, "paths": [
        {"target": "web-02.example", "likelihood": "independent"}]}}}
    res = {"behaviour": {"verdict": verdict, "lead": lead or {}}}
    return workspace.what_happened_narrative(res, {"steps": [], "creds": []}, snap, ep)


class WhatHappenedWordingTest(unittest.TestCase):
    def test_changes_alone_are_linked_activity_not_an_attack(self):
        txt = narrative()
        self.assertNotIn("attack chain", txt)
        self.assertIn("E10–E50", txt)
        self.assertIn("linked activity", txt)

    def test_a_key_entity_taking_part_is_not_called_independent(self):
        txt = narrative()
        self.assertNotIn("independent of", txt)
        self.assertIn(f"{KEY} itself takes part", txt)

    def test_a_key_entity_absent_from_the_activity_may_be_independent(self):
        eps = [change("E10", T, "timeline.new", "bob.example"),
               change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
        self.assertIn(f"independent of {KEY}", narrative(eps=eps))

    def test_an_established_compromise_is_called_an_attack_chain(self):
        txt = narrative(verdict="lead", lead={"kind": "compromise"})
        self.assertIn("The most likely attack chain is", txt)


if __name__ == "__main__":
    unittest.main()
