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
        self.assertIn("(E10, E50)", txt)                    # two episodes, not a run between them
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
        self.assertIn("a change, with Large response inside", first)
        self.assertNotIn("web · access", first)             # the sentence names what happened; the table its source

    def test_windows_that_overlap_are_told_as_concurrent_and_later_ones_in_order(self):
        eps = [change("E10", T, "timeline.new", KEY), change("E11", T + 1800, "timeline.volume", "",
                                                             source="dc · win")]
        first = self.opening(narrative(eps=eps))
        self.assertNotIn("->", first)
        self.assertNotIn("at the same time", first)         # an overlap does not prove the events were simultaneous
        self.assertIn("(overlapping windows)", first)
        linked(eps)
        link(eps[1], eps[0])
        self.assertIn("(overlapping windows, linked by 192.0.2.10)", self.opening(narrative(eps=eps)))
        eps = [change("E11", T + 1800, "timeline.volume", "", source="dc · win"), change("E10", T, "timeline.new", KEY)]
        eps[0]["what"], eps[1]["what"] = "a volume spike in this source", "first events of alice.example in this source"
        first = self.opening(narrative(eps=eps))
        self.assertLess(first.index("first events of alice.example"), first.index("a volume spike"))
        first = self.opening(narrative())
        self.assertIn("->", first)
        self.assertNotIn("at the same time", first)

    def test_identical_windows_never_follow_one_another(self):
        a, b = change("E10", T, "timeline.new", KEY), change("E11", T, "timeline.volume", "", source="dc · win")
        for t1 in (T + 3600, None):                         # identical windows, and identical instants
            a["t1"] = b["t1"] = t1
            first = self.opening(narrative(eps=[a, b]))
            self.assertNotIn("->", first)
            self.assertIn("(overlapping windows)", first)

    def test_the_key_figures_count_a_detection_inside_a_change_window(self):
        from voyager.analyzers.incident import report
        eps = [change("E10", T, "timeline.new", KEY), change("E50", T + 7200, "timeline.volume", "",
                                                             inside=[large_response()])]
        ep = {"all": eps, "groups": [eps], "chain": eps}
        fig = report._key_figures({"keys": [KEY], "period": [T, T + 9000]}, {"steps": [], "context": [], "creds": []},
                                  ep)[1]
        self.assertIn("2 changes", fig)
        self.assertIn("(2 changes, 0 standalone detections); 1 detection inside a change's window", fig)

    def test_a_change_is_told_without_its_source(self):
        a = change("E10", T, "timeline.new", KEY)
        a["what"] = "first events of alice.example in this source"
        first = self.opening(narrative(eps=[a, change("E50", T + 7200, "timeline.volume", "")]))
        self.assertIn("first events of alice.example -> a change", first)
        self.assertNotIn("in this source", first)
        self.assertNotIn("web · access", first)
        b = change("E11", T + 7200, "timeline.new", KEY, source="dc · win", inside=[large_response()])
        b["what"] = a["what"]                               # the same change in two sources: each names its own
        first = self.opening(narrative(eps=[a, b]))
        self.assertIn("first events of alice.example in web · access -> first events of alice.example in dc · win, "
                      "with Large response inside", first)

    def test_repeated_identical_steps_are_told_once_with_their_count(self):
        eps = [detection(f"E{i}", T + i * 7200) for i in (1, 2, 3)]
        eps.append(change("E9", T + 9 * 7200, "timeline.busy", KEY))
        eps[-1]["what"] = "a busy window of alice.example in this source"
        first = self.opening(narrative(eps=eps))
        self.assertIn("SQL injection request (3 times) -> a busy window of alice.example", first)
        self.assertEqual(first.count("SQL injection request"), 1)
        b = detection("E4", T + 2 * 7200 + 10)              # overlapping the second: told together, counted
        first = self.opening(narrative(eps=eps[:3] + [b]))
        self.assertIn("SQL injection request (2 times) (overlapping windows)", first)


def linked(eps):
    """The fields the linker gives every episode, on the fixture's episodes."""
    for e in eps:
        e.update({"link": None, "led": [], "also": [], "corr": [], "drivers": set(), "notes": {}, "creds": [],
                  "cats": [], "state": "chain", "kinds": []})
    return eps


def link(b, a, value="192.0.2.10"):
    """b linked to a through an address both hold."""
    a["ents"][("ip", value)] = b["ents"][("ip", value)] = value
    b["link"] = {"to": a, "via": [("ip", value)]}
    a["led"].append(b)


def text(inl):
    return "".join(x if isinstance(x, str) else x[2] for x in inl)


class SequenceWordingTest(unittest.TestCase):
    """Stage F: "follows" / "followed by" only where one window ends before the next starts, in the scenario lines,
    the episode table's Link column and the cards alike (one order relation); overlapping or identical windows are
    told as overlapping, linked by the entity they share."""

    def pair(self, t, t1):
        a = change("E10", T, "timeline.new", KEY)
        b = change("E11", t, "timeline.volume", "", source="dc · win")
        b["t1"] = t1
        for e in (a, b):
            e["obj"]["f"].update({"count": 1, "criterion": "a change", "cat": "timeline"})
            e["obj"].update({"hosts": [], "hits": set()})
        linked([a, b])
        link(b, a)
        return a, b

    def told(self, a, b):
        from voyager.analyzers.incident import cards, lines, report
        rows = next(blk for blk in report._table({}, {}, {"all": [a, b], "groups": [[a, b]]}, False)
                    if blk[0] == "table")[2]
        card = [text(x) if isinstance(x, list) else x for x in cards._card({}, b, False)[3][1][1]]
        return text(lines._line(a)[0]), text(lines._line(b)[0]), rows[1][-1], " | ".join(map(str, card))

    def test_overlapping_and_identical_windows_are_told_as_overlapping_everywhere(self):
        for t, t1 in ((T + 1800, T + 5400), (T, T + 3600)):
            first, second, cell, card = self.told(*self.pair(t, t1))
            for said in (first, second, cell, card):
                self.assertNotIn("follow", said)
            self.assertIn("overlapping windows with E11, linked by 192.0.2.10", first)
            self.assertIn("overlapping windows with E10, linked by 192.0.2.10", second)
            self.assertEqual("overlapping windows with E10, linked by 192.0.2.10", cell)
            self.assertIn("overlapping windows with E10", card)
            self.assertNotIn("later", card)

    def test_a_shared_entity_in_time_is_told_as_shared_whatever_the_episodes_are(self):
        from voyager.analyzers.incident import cards, episodes, lines
        a, b = self.pair(T + 7200, T + 9000)
        other = change("E12", T + 600, "timeline.volume", "", source="proxy · web")
        linked([other])
        other["obj"]["f"].update({"count": 1, "criterion": "a change", "cat": "timeline"})
        other["ents"][("ip", "198.51.100.20")] = a["ents"][("ip", "198.51.100.20")] = "198.51.100.20"
        a["corr"].append((other, ("ip", "198.51.100.20")))
        said = text(lines._line(a)[0])
        self.assertNotIn("confirmed by", said)
        self.assertIn("shares 198.51.100.20 with E12 in proxy · web", said)
        a["obj"].update({"hosts": [], "hits": set()})
        a["obj"]["f"].update({"count": 1, "criterion": "a change", "cat": "timeline"})
        card = " | ".join(text(x) if isinstance(x, list) else x for x in cards._card({}, a, False)[3][1][1])
        self.assertNotIn("confirmed by", card)
        self.assertIn("shares 198.51.100.20 with E12", card)
        a["kind"] = other["kind"] = "detection"            # two detections sharing only an address and a time
        said = text(lines._line(a)[0])
        self.assertNotIn("confirm", said)
        self.assertIn("shares 198.51.100.20 with E12 in proxy · web", said)
        # sharing an entity is a link; whether one follows the other is the time relation alone
        self.assertNotIn("follows an earlier one when", episodes.CRITERION_LINK)
        self.assertIn("overlap", episodes.CRITERION_LINK)
        self.assertNotIn("confirm", episodes.CRITERION_CORR)

    def test_an_unrelated_group_joins_overlapping_titles_without_arrows(self):
        from voyager.analyzers.incident import report
        a, b, c = detection("E20", T), detection("E21", T + 30), detection("E22", T + 7200)
        b["obj"]["f"]["title"], c["obj"]["f"]["title"] = "Mailbox rule created", "Large response"
        said = text(report._unrelated_line([a, b])[0])
        self.assertNotIn("->", said)                         # overlapping windows: no order is told
        self.assertIn("SQL injection request, Mailbox rule created (", said)
        said = text(report._unrelated_line([a, b, c])[0])
        self.assertIn("SQL injection request, Mailbox rule created -> Large response (", said)
        b["t"], b["t1"] = T, T + 60                          # identical windows
        self.assertNotIn("->", text(report._unrelated_line([a, b])[0]))

    def test_a_recurring_rhythm_is_one_line_with_its_occurrences(self):
        from voyager.analyzers.incident import report
        logon = detection("E6", T)
        spikes = [change(n, T + d * 86400, "timeline.volume", KEY, inside=[large_response()])
                  for n, d in (("E9", 1), ("E20", 2), ("E21", 3))]
        g = linked([logon] + spikes)
        for e in g:
            e["obj"]["f"].update({"count": 1, "criterion": "a change", "cat": "timeline"})
            e["obj"].setdefault("hosts", [])
            e["obj"].setdefault("hits", set())
        for s in spikes:
            s["what"] = "a spike of the events of alice.example in this source"
            link(s, logon)
        items = [text(x[0]) for x in report._group_lines(g, {})]
        self.assertEqual(len(items), 2)                     # the detection, and the rhythm once
        self.assertTrue(items[1].startswith("E9 "), items[1])
        self.assertIn("recurs 3 times, from 2026-09-22", items[1])
        self.assertIn("to 2026-09-24", items[1])
        self.assertIn("(E9, E20, E21)", items[1])

    def test_a_window_after_another_follows_it(self):
        first, second, cell, card = self.told(*self.pair(T + 7200, T + 9000))
        self.assertIn("followed by E11 via 192.0.2.10", first)
        self.assertIn("follows E10, shown via 192.0.2.10", second)
        self.assertEqual("follows E10 via 192.0.2.10", cell)
        self.assertIn("follows E10", card)


if __name__ == "__main__":
    unittest.main()
