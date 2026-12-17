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


INDEP = [{"target": "web-02.example", "likelihood": "independent"}]


def detection(n, t, sev="high"):
    return {"n": n, "t": t, "t1": t + 60, "kind": "detection", "source": "web · access", "what": "SQL injection",
            "ents": {}, "inside": [], "sev": sev,
            "obj": {"f": {"title": "SQL injection request", "rule": "web.sqli", "sev": sev, "source": "web · access",
                          "t0": t, "t1": t}, "hosts": ["web-02.example"], "hits": set()}}


def narrative(verdict="unknown", lead=None, eps=None, paths=INDEP):
    eps = eps or [change("E10", T, "timeline.new", KEY),
                  change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
    ep = {"groups": [eps], "start": eps[0], "all": eps, "unlinked": [], "baseline": []}
    snap = {"keys": [KEY], "assessment": {"chains": {"anchor": KEY, "paths": list(paths)}}}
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
        self.assertIn(f"in which {KEY} takes part", txt)

    def test_a_key_entity_absent_from_the_activity_may_be_independent(self):
        eps = [change("E10", T, "timeline.new", "bob.example"),
               change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
        self.assertIn(f"independent of {KEY}", narrative(eps=eps))

    def test_a_compromise_lead_supported_by_this_activity_is_called_an_attack_chain(self):
        txt = narrative(verdict="lead", lead={"kind": "compromise", "supporting_eps": ["E10", "E50"]})
        self.assertIn("The most likely attack chain is", txt)

    def test_a_compromise_lead_resting_on_other_episodes_does_not_make_this_an_attack(self):
        txt = narrative(verdict="lead", lead={"kind": "compromise", "supporting_eps": ["E90"]})
        self.assertNotIn("attack chain", txt)
        self.assertIn("linked activity", txt)

    def test_a_high_severity_request_of_unknown_outcome_is_not_an_established_attack(self):
        eps = [detection("E10", T), change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
        txt = narrative(eps=eps)
        self.assertNotIn("attack chain", txt)

    def test_without_a_known_link_the_key_entity_is_not_called_independent(self):
        eps = [change("E10", T, "timeline.new", "bob.example"),
               change("E50", T + 7200, "timeline.volume", "", inside=[large_response()])]
        txt = narrative(eps=eps, paths=())
        self.assertNotIn("independent", txt)
        self.assertIn(f"no link to {KEY} is established", txt)


class OpeningChronologyTest(unittest.TestCase):
    """Stage F: the opening tells a group of changes as changes (what changed, in which source), a detection folded
    into a change's window as embedded in it, and the windows in their actual time order: overlapping windows are
    concurrent, never "one, then the other"."""

    @staticmethod
    def opening(txt):
        return next(s for s in txt.split(". ") if s.startswith(("The most closely linked", "The most likely")))

    def test_a_group_of_changes_is_named_by_its_changes_not_by_a_detection_inside_one(self):
        first = self.opening(narrative())
        self.assertNotIn("activity is Large response", first)
        self.assertIn("a change in web · access", first)
        self.assertIn("Large response inside", first)

    def test_windows_that_overlap_are_told_as_concurrent_and_later_ones_in_order(self):
        eps = [change("E10", T, "timeline.new", KEY), change("E11", T + 1800, "timeline.volume", "",
                                                             source="dc · win")]
        first = self.opening(narrative(eps=eps))
        self.assertNotIn("->", first)
        self.assertIn("at the same time as", first)
        eps = [change("E11", T + 1800, "timeline.volume", "", source="dc · win"), change("E10", T, "timeline.new", KEY)]
        first = self.opening(narrative(eps=eps))
        self.assertLess(first.index("a change in web · access"), first.index("a change in dc · win"))
        first = self.opening(narrative())
        self.assertIn("->", first)
        self.assertNotIn("at the same time", first)

    def test_the_key_figures_count_a_detection_inside_a_change_window(self):
        from voyager.analyzers.incident import report
        eps = [change("E10", T, "timeline.new", KEY), change("E50", T + 7200, "timeline.volume", "",
                                                             inside=[large_response()])]
        ep = {"all": eps, "groups": [eps], "chain": eps}
        fig = report._key_figures({"keys": [KEY], "period": [T, T + 9000]}, {"steps": [], "context": [], "creds": []},
                                  ep)[1]
        self.assertIn("2 changes", fig)
        self.assertIn("1 detection inside a change's window", fig)


if __name__ == "__main__":
    unittest.main()
