"""E(g): missing evidence is named per claim it could change, with its state, and ranked by decision value."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from voyager.analyzers.incident import gaps  # noqa: E402

H = 3600
T = 1_700_000_000


def exposure(status, acct="jdoe", cid="C1", ref="K1"):
    obs = {"o1": {"obs_id": "o1", "kind": "cred_exposed", "target_val": acct, "source": "web"}}
    w = [{"id": "W1", "obs": "o1", "t": float(T), "source": "web"}]
    c = {"id": cid, "kind": "use", "status": status, "cred": ref, "text": "x",
         "support": [{"w": "W1", "role": "exposure"}], "oppose": []}
    return [c], w, obs


def src(series_from=T - 10 * H, pulled=True, auth=True, n=5):
    return {"pulled": pulled, "auth": auth, "t0": series_from, "t1": T + 48 * H, "events": n}


class GapTest(unittest.TestCase):
    def build(self, claims, wits, obs, sources, export="complete"):
        return gaps.build(claims, wits, obs, sources=sources, export_status=export, period=(T - 10 * H, T + 48 * H))

    def test_states_are_told_apart_per_source(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {
            "auth_a": src(pulled=False),                     # profiled, never pulled
            "auth_b": src(series_from=T + 5 * H),            # holds nothing from the exposure on
            "auth_c": src(),                                 # pulled, covers it: nothing found
            "web": src(auth=False),                          # not where a logon would be
        })
        by = {x["source"]: x["state"] for x in g}
        self.assertEqual(by, {"auth_a": "not pulled", "auth_b": "before the source's data",
                              "auth_c": "nothing found"})
        self.assertTrue(all(x["claims"] == ["C1"] for x in g))
        self.assertEqual(next(x["window"] for x in g if x["source"] == "auth_b"), [T, T + 5 * H])   # only the gap
        self.assertEqual(claims[0]["gaps"], [x["id"] for x in g])

    def test_a_failed_export_is_its_own_state(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"auth_c": src()}, export="failed")
        self.assertEqual([x["state"] for x in g], ["failed or cut short"])

    def test_unnamed_credential_needs_the_account_field_of_its_own_line(self):
        claims, wits, obs = exposure("not examined")
        g = self.build(claims, wits, obs, {"auth_a": src(pulled=False)})
        self.assertEqual([(x["state"], x["field"], x["source"]) for x in g],
                         [("field missing", "account name", "web")])

    def test_a_rare_decisive_gap_outranks_a_frequent_one_that_decides_little(self):
        use_c, wits, obs = exposure("not shown")
        obs["r1"] = {"obs_id": "r1", "kind": "http", "target_val": "web01", "source": "proxy"}
        wits.append({"id": "W2", "obs": "r1", "t": float(T + H), "source": "proxy"})
        req = {"id": "C2", "kind": "request", "status": "not shown", "text": "y",
               "support": [{"w": "W2", "role": "request"}], "oppose": []}
        g = self.build(use_c + [req], wits, obs, {
            "auth_rare": src(pulled=False, n=3),
            "busy": src(pulled=False, auth=False, n=9_000_000),
        })
        busy = next(x for x in g if x["source"] == "busy")
        self.assertEqual((g[0]["claims"], g[0]["source"]), (["C1"], "auth_rare"))
        self.assertGreater(g[0]["value"], busy["value"])

    def test_a_scoped_retry_closes_only_the_gap_it_addressed(self):
        claims, wits, obs = exposure("not shown")
        before = self.build(claims, wits, obs, {"auth_a": src(pulled=False), "auth_b": src(pulled=False)})
        claims, wits, obs = exposure("not shown")
        after = self.build(claims, wits, obs, {"auth_a": src(), "auth_b": src(pulled=False)})
        st = lambda g: {(x["source"], x["state"]) for x in g}   # noqa: E731
        self.assertEqual(st(before) - st(after), {("auth_a", "not pulled")})
        self.assertIn(("auth_b", "not pulled"), st(after))

    def test_settled_claims_have_no_gaps_and_counts_carry_no_names(self):
        claims, wits, obs = exposure("against")
        self.assertEqual(self.build(claims, wits, obs, {"auth_a": src(pulled=False)}), [])
        claims, wits, obs = exposure("not shown", acct="jdoe")
        g = self.build(claims, wits, obs, {"auth_a": src(pulled=False), "auth_c": src()})
        cnt = gaps.counts(g)
        self.assertEqual(cnt, [{"state": "not pulled", "field": "logon", "n": 1},
                               {"state": "nothing found", "field": "logon", "n": 1}])
        self.assertNotIn("jdoe", repr(cnt))
        self.assertNotIn("auth_a", repr(cnt))

    def test_a_possible_use_needs_the_origin_of_the_account_logon_not_more_pulls(self):
        claims, wits, obs = exposure("possible")
        wits.append({"id": "W2", "obs": "l1", "t": float(T + H), "source": "auth_c"})
        claims[0]["support"].append({"w": "W2", "role": "account logon"})
        g = self.build(claims, wits, obs, {"auth_a": src(pulled=False), "auth_c": src()})
        self.assertEqual([(x["state"], x["field"], x["source"]) for x in g],
                         [("field missing", "logon origin", "auth_c")])

    def test_no_logon_source_at_all_is_named(self):
        claims, wits, obs = exposure("not shown")
        g = self.build(claims, wits, obs, {"web": src(auth=False)})
        self.assertEqual([x["state"] for x in g], ["no source"])


if __name__ == "__main__":
    unittest.main()
