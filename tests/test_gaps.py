"""E(g): missing evidence is named per claim it could change, with its state, source and window, and ranked by the
decision it could change. A state rests on what was searched (the key entity, its range, the hours each source held
its events) and what was pulled, never on volume or on a guess at what a source keeps."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from voyager.analyzers.incident import gaps  # noqa: E402
from voyager.analyzers.incident.workspace import _AUTH_SRC_HINT  # noqa: E402

H = 3600
T = 1_700_002_800 // H * H                          # on the hour
END = T + 48 * H


def exposure(status, acct="jdoe", cid="C1", ref="K1"):
    obs = {"o1": {"obs_id": "o1", "kind": "cred_exposed", "target_val": acct, "source": "web"}}
    w = [{"id": "W1", "obs": "o1", "t": float(T), "source": "web"}]
    c = {"id": cid, "kind": "use", "status": status, "cred": ref, "text": "x",
         "support": [{"w": "W1", "role": "exposure"}], "oppose": []}
    return [c], w, obs


def searched(value="jdoe", ranges=((T - 10 * H, END),), hours=None, pulled=(), scope="all"):
    """One finished search slice (its base search reaching every source unless `scope` says otherwise)."""
    return {"value": value, "range": list(ranges[0]), "hours": hours or {}, "pulled": list(pulled),
            "scope": {} if scope == "all" else scope}


class GapTest(unittest.TestCase):
    def build(self, claims, wits, obs, sources, scopes, export="complete"):
        return gaps.build(claims, wits, obs, sources=sources, searched=scopes, export_status=export,
                          period=(T - 10 * H, END))

    def test_states_rest_on_what_was_searched_and_pulled(self):
        claims, wits, obs = exposure("not shown")
        src = {"auth_a": {"auth": True}, "auth_c": {"auth": True}, "auth_d": {"auth": True}, "web": {"auth": False}}
        g = self.build(claims, wits, obs, src, [searched(
            hours={"auth_a": [T + 2 * H], "auth_c": [T + 3 * H], "web": [T]}, pulled=["auth_c", "web"])])
        by = {x["source"]: (x["state"], x["window"]) for x in g if x["state"] != "nothing found"}
        by.update({x["source"]: (x["state"], x["window"]) for x in g if x["source"] != "auth_a"})
        self.assertEqual(by["auth_a"], ("not pulled", [T + 2 * H, T + 3 * H]))    # held its events, never pulled
        self.assertEqual(by["auth_c"][0], "nothing found")                       # pulled: no logon in it
        self.assertEqual(by["auth_d"], ("nothing found", [T, END]))              # searched: none of its events
        self.assertNotIn("web", by)
        self.assertTrue(all(x["cost"] for x in g))

    def test_a_stretch_outside_the_search_is_not_searched_and_says_so(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"auth_d": {"auth": True}}, [searched(ranges=((T - 10 * H, T + 10 * H),))])
        self.assertEqual([(x["state"], x["window"]) for x in g],
                         [("not searched", [T + 10 * H, END]), ("nothing found", [T, T + 10 * H])])

    def test_an_account_never_searched_is_not_a_negative(self):
        claims, wits, obs = exposure("not shown", acct="CORP\\asmith")
        g = self.build(claims, wits, obs, {"auth_d": {"auth": True}}, [searched()])
        self.assertEqual([(x["state"], x["entity"]) for x in g], [("not searched", "CORP\\asmith")])
        claims, wits, obs = exposure("not shown", acct="CORP\\jdoe")             # the same account, as written
        self.assertEqual([x["state"] for x in self.build(claims, wits, obs, {"auth_d": {"auth": True}},
                                                         [searched()])], ["nothing found"])

    def test_a_failed_export_is_its_own_state(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"auth_c": {"auth": True}},
                       [searched(hours={"auth_c": [T + H]}, pulled=["auth_c"])], export="failed")
        self.assertEqual([x["state"] for x in g], ["failed or cut short"])

    def test_unnamed_credential_needs_the_account_field_of_its_own_line(self):
        claims, wits, obs = exposure("not examined")
        g = self.build(claims, wits, obs, {"auth_a": {"auth": True}}, [])
        self.assertEqual([(x["state"], x["field"], x["source"]) for x in g], [("field missing", "account name", "web")])
        self.assertIn("web", g[0]["cost"])

    def test_a_rare_decisive_gap_outranks_a_frequent_one_that_decides_little(self):
        use_c, wits, obs = exposure("not shown")
        obs["r1"] = {"obs_id": "r1", "kind": "http", "target_val": "web01", "source": "proxy"}
        wits.append({"id": "W2", "obs": "r1", "t": float(T + H), "source": "proxy"})
        req = {"id": "C2", "kind": "request", "status": "not shown", "text": "y",
               "support": [{"w": "W2", "role": "request"}], "oppose": []}
        busy = {str(T + k * H) for k in range(40)}
        g = self.build(use_c + [req], wits, obs, {"auth_rare": {"auth": True}, "busy": {"auth": False}},
                       [searched(hours={"auth_rare": [T + H]}),
                        searched("web01", hours={"busy": sorted(int(h) for h in busy)})])
        self.assertEqual((g[0]["claims"], g[0]["source"], g[0]["state"]), (["C1"], "auth_rare", "not pulled"))
        self.assertGreater(g[0]["value"], next(x for x in g if x["source"] == "busy")["value"])

    def test_a_retry_of_one_stretch_closes_only_that_stretch_of_the_same_source(self):
        claims, wits, obs = exposure("not shown")
        src = {"auth_a": {"auth": True}}
        before = self.build(claims, wits, obs, src, [searched(ranges=((T - 10 * H, T - H),))])
        self.assertEqual([(x["state"], x["window"]) for x in before], [("not searched", [T, END])])
        claims, wits, obs = exposure("not shown")
        after = self.build(claims, wits, obs, src, [searched(ranges=((T - 10 * H, T - H),)),
                                                    searched(ranges=((T, T + 12 * H),))])
        self.assertEqual([(x["state"], x["window"]) for x in after],
                         [("not searched", [T + 12 * H, END]), ("nothing found", [T, T + 12 * H])])

    def test_settled_claims_have_no_gaps_and_counts_carry_no_names(self):
        claims, wits, obs = exposure("against")
        self.assertEqual(self.build(claims, wits, obs, {"auth_a": {"auth": True}}, []), [])
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"auth_a": {"auth": True}, "auth_c": {"auth": True}},
                       [searched(hours={"auth_a": [T + H]})])
        cnt = gaps.counts(g)
        self.assertEqual(cnt, [{"state": "not pulled", "field": "logon", "n": 1},             # the hour it held
                               {"state": "nothing found", "field": "logon", "n": 3}])     # before, after, auth_c
        self.assertNotIn("jdoe", repr(cnt))
        self.assertNotIn("auth_a", repr(cnt))

    def test_a_possible_use_needs_the_origin_of_the_account_logon_not_more_pulls(self):
        claims, wits, obs = exposure("possible")
        wits.append({"id": "W2", "obs": "l1", "t": float(T + H), "source": "auth_c"})
        claims[0]["support"].append({"w": "W2", "role": "account logon"})
        g = self.build(claims, wits, obs, {"auth_a": {"auth": True}, "auth_c": {"auth": True}}, [searched()])
        self.assertEqual([(x["state"], x["field"], x["source"]) for x in g], [("field missing", "logon origin", "auth_c")])
        self.assertTrue(g[0]["cost"])

    def test_a_possible_use_without_a_logon_needs_the_logon(self):
        claims, wits, obs = exposure("possible")
        wits.append({"id": "W2", "obs": "a1", "t": float(T + H), "source": "web"})
        claims[0]["support"].append({"w": "W2", "role": "account activity"})
        g = self.build(claims, wits, obs, {"auth_a": {"auth": True}}, [searched()])
        self.assertEqual([(x["field"], x["source"], x["state"]) for x in g], [("logon", "auth_a", "nothing found")])

    def test_a_request_on_the_only_source_keeps_it_and_its_failure(self):
        obs = {"r1": {"obs_id": "r1", "kind": "http", "target_val": "web01", "source": "proxy"}}
        wits = [{"id": "W1", "obs": "r1", "t": float(T), "source": "proxy"}]
        req = {"id": "C1", "kind": "request", "status": "not shown", "text": "y",
               "support": [{"w": "W1", "role": "request"}], "oppose": []}
        g = self.build([req], wits, obs, {"proxy": {"auth": False}},
                       [searched("web01", hours={"proxy": [T]}, pulled=["proxy"])], export="failed")
        self.assertEqual([(x["source"], x["state"]) for x in g], [("proxy", "failed or cut short")])

    def test_a_claim_lists_its_gaps_in_rank_order(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"a": {"auth": True}, "z": {"auth": True}},
                       [searched(hours={"z": [T + H]})])
        self.assertEqual([(x["source"], x["state"]) for x in g][:2], [("z", "not pulled"), ("a", "nothing found")])
        self.assertEqual(claims[0]["gaps"], [x["id"] for x in g])

    def test_no_logon_source_at_all_is_named(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"web": {"auth": False}}, [searched()])
        self.assertEqual([x["state"] for x in g], ["no source"])

    def test_the_logon_source_hint_reads_whole_words(self):
        self.assertTrue(_AUTH_SRC_HINT.search("main · WinEventLog:Security"))
        self.assertTrue(_AUTH_SRC_HINT.search("idx · ad"))
        self.assertFalse(_AUTH_SRC_HINT.search("proxy · download"))
        self.assertFalse(_AUTH_SRC_HINT.search("mail · spam"))


class SliceTest(unittest.TestCase):
    """Audit B1-B3: each search slice keeps its own bounds, counts, pulls and scope; only finished ones count."""

    def states(self, scopes, acct="jdoe", source="auth_a"):
        claims, wits, obs = exposure("not shown", acct=acct)
        g = gaps.build(claims, wits, obs, sources={source: {"auth": True}}, searched=scopes,
                       period=(T - 10 * H, END))
        return [(x["state"], x["window"]) for x in sorted(g, key=lambda x: x["window"][0])]

    def test_a_pulled_slice_does_not_hide_the_unpulled_slice_next_to_it(self):
        a = searched(ranges=((T, T + 5 * H),), hours={"auth_a": [T + H]}, pulled=["auth_a"])
        b = searched(ranges=((T + 5 * H, END),), hours={"auth_a": [T + 6 * H]})
        self.assertEqual(self.states([a, b]), [("nothing found", [T, T + 6 * H]),
                                               ("not pulled", [T + 6 * H, T + 7 * H]),
                                               ("nothing found", [T + 7 * H, END])])

    def test_the_empty_hours_between_two_unpulled_hours_are_checked_not_unpulled(self):
        s = searched(ranges=((T, END),), hours={"auth_a": [T + H, T + 5 * H]})
        self.assertEqual(self.states([s]), [("nothing found", [T, T + H]), ("not pulled", [T + H, T + 2 * H]),
                                            ("nothing found", [T + 2 * H, T + 5 * H]),
                                            ("not pulled", [T + 5 * H, T + 6 * H]), ("nothing found", [T + 6 * H, END])])

    def test_a_search_in_one_realm_says_nothing_of_another(self):
        self.assertEqual(self.states([searched("user@a.example")], acct="user@b.example"),
                         [("not searched", [T, END])])
        self.assertEqual(self.states([searched("user")], acct="user@b.example"), [("nothing found", [T, END])])
        self.assertEqual(self.states([searched("CORP\\user")], acct="user"), [("not searched", [T, END])])

    def test_a_source_the_base_search_did_not_reach_was_not_searched(self):
        only_os = {"index": ["os"]}
        self.assertEqual(self.states([searched(scope=only_os)], source="web · access"), [("not searched", [T, END])])
        self.assertEqual(self.states([searched(scope=only_os)], source="os · auth"), [("nothing found", [T, END])])
        self.assertEqual(self.states([searched(scope=None)], source="os · auth"), [("not searched", [T, END])])
        # audit C2: hits of a base search of unknown reach show part of the source, not the rest
        self.assertEqual(self.states([searched(scope=None, hours={"os · auth": [T + H]}, pulled=["os · auth"])],
                                     source="os · auth"), [("not searched", [T, END])])

    def test_overlapping_searches_keep_the_strongest_proof_in_either_order(self):
        """Audit C1: a bare search held the hour unpulled, a qualified retry pulled it: pulled, in any order."""
        bare = searched("user", ranges=((T, END),), hours={"auth_a": [T]})
        exact = searched("user@a.example", ranges=((T, T + 2 * H),), hours={"auth_a": [T]}, pulled=["auth_a"])
        want = [("nothing found", [T, END])]
        self.assertEqual(self.states([bare, exact], acct="user@a.example"), want)
        self.assertEqual(self.states([exact, bare], acct="user@a.example"), want)
        short = searched("user@a.example", ranges=((T + H, T + 2 * H),))         # the uncovered tail stays held
        self.assertEqual(self.states([short, bare], acct="user@a.example"),
                         [("not pulled", [T, T + H]), ("nothing found", [T + H, END])])


class FinishedSliceTest(unittest.TestCase):
    """Audit B2: a slice recorded before it ran (or cut off) covers nothing; a finished one keeps its own bounds."""

    def test_only_finished_slices_with_their_own_bounds_and_pulls(self):
        import json
        import shutil
        import tempfile
        from unittest import mock
        from voyager.analyzers.anomalies import detect
        from voyager import pivot_graph as pg
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)

        def run(gid, state, raw_seeds=None):
            (tmp / "groups" / gid / "stage1").mkdir(parents=True)
            (tmp / "groups" / gid / "stage1" / "manifest.json").write_text(
                json.dumps({"windows": [{"state": "done"}, {"state": state}]}), encoding="utf-8")
            if raw_seeds is not None:
                (tmp / "groups" / gid / "raw" / "os__auth").mkdir(parents=True)
                (tmp / "groups" / gid / "raw" / "os__auth" / "node.json").write_text(
                    json.dumps({"index": "os", "sourcetype": "auth", "seeds": raw_seeds}), encoding="utf-8")
        run("g1", "done", ["0"])
        run("g2", "running")
        case = {"groups": {"g1": {"search": {"earliest": T, "latest": T + 5 * H, "base_search": "index=*"}},
                           "g2": {"search": {"earliest": T + 5 * H, "latest": END, "base_search": "index=*"}}}}
        sd = {"value": "jdoe", "group": "g1", "gi": 0, "search": {"earliest": T, "latest": END},
              "extra_groups": [{"group": "g2", "gi": 0, "earliest": T + 5 * H, "latest": END, "done": False}]}
        nodes = {("os", "auth"): {"count": 3, "bins": {T + H: 3}}}
        with mock.patch.object(pg, "stage1_nodes", return_value=nodes):
            out = detect._slices(tmp, case, sd)
        self.assertEqual(out, [{"value": "jdoe", "range": [T, T + 5 * H], "hours": {"os · auth": [T + H]},
                                "pulled": ["os · auth"], "scope": {}}])

    def test_a_base_search_of_other_terms_reaches_an_unknown_scope(self):
        from voyager.analyzers.anomalies import detect
        self.assertEqual(detect._scope("index=*"), {})
        self.assertEqual(detect._scope('index=os sourcetype="auth*"'), {"index": ["os"], "sourcetype": ["auth*"]})
        self.assertIsNone(detect._scope("index=os host=srv01"))
        self.assertIsNone(detect._scope(None))                       # audit C2: not recorded is not index=*


if __name__ == "__main__":
    unittest.main()
