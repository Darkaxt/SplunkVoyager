"""Stage E (f): one claim/evidence model. Each material claim names the exact observed witnesses (observation, time,
source, proof reference) that support it and those that oppose it, from the decision that produced it: exposure is not
use, a request is not an execution, a reset or a failed logon opposes use. A witness shared by two claims is one
witness, so selecting it from either side focuses the same evidence.

Invented fixtures and RFC 5737 documentation IPs only."""
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _model(obs, links, anchor):
    from voyager.analyzers.incident import temporal
    return temporal.build_temporal_model(anchor, obs, links=links)


def _exposed(t=1000.0, **kw):
    o = {"obs_id": "O_EXP", "kind": "cred_exposed", "cred_ref": "K1", "subject_typ": "host",
         "subject_val": "web01.example", "target_typ": "account", "target_val": "acct_a", "source": "web · log",
         "time_kind": "point", "t0": t, "t1": t, "outcome": "effect", "occurrences": [(t, t, 1, "cred:K1")],
         "proof_refs": ["cred:K1"], "summary": "Credential exposed (Password)", "clock_skew_s": 0.0}
    o.update(kw)
    return o


def _logon(oid, t, outcome="effect", source="auth · log", host="app01.example", occ=None, **kw):
    o = {"obs_id": oid, "kind": "logon", "subject_typ": "account", "subject_val": "acct_a",
         "target_typ": "host", "target_val": host, "source": source, "time_kind": "point", "t0": t, "t1": t,
         "outcome": outcome, "summary": f"Logged onto {host}", "clock_skew_s": 0.0}
    if occ:
        o.update(time_kind="recurring", occurrences=occ, t0=occ[0][0], t1=occ[-1][1])
    o.update(kw)
    return o


def _enables(f, t, n=1, ent="account:acct_a"):
    return {"link_id": f"L{n}", "from_obs": f, "to_obs": t, "edge_kind": "enables", "shared_entity": ent}


def _claims(ev_model, beh=None):
    from voyager.analyzers.incident import claims
    return claims.build(ev_model, beh)


def _by_kind(out, kind):
    return [c for c in out["claims"] if c["kind"] == kind]


def _w(out, wid):
    return next(w for w in out["witnesses"] if w["id"] == wid)


class ExposureAndUseTest(unittest.TestCase):
    def test_exposure_only_is_not_use(self):
        out = _claims(_model([_exposed()], [], "O_EXP"))
        c = _by_kind(out, "use")
        self.assertEqual(len(c), 1, out)
        self.assertEqual(c[0]["status"], "not shown")
        self.assertIn("password of acct_a (K1)", c[0]["text"])
        roles = [(e["role"], _w(out, e["w"])["obs"]) for e in c[0]["support"]]
        self.assertEqual(roles, [("exposure", "O_EXP")])
        self.assertEqual(c[0]["oppose"], [])
        w = _w(out, c[0]["support"][0]["w"])
        self.assertEqual((w["t"], w["ref"], w["proof"]), (1000.0, "cred:K1", "stored"))

    def test_corroborated_use_names_the_exact_landing_witness(self):
        occ = [(2000.0 + 60 * i, 2000.0 + 60 * i, 1, f"auth:ev{i}") for i in range(20)]
        obs = [_exposed(t=3000.0), _logon("O_USE", 0, occ=occ)]
        out = _claims(_model(obs, [_enables("O_EXP", "O_USE")], "O_EXP"))
        c = _by_kind(out, "use")[0]
        self.assertEqual(c["status"], "possible")         # the account logged on; which password is not known
        self.assertIn("itself is not established", c["text"])
        use = [e for e in c["support"] if e["role"] == "account logon"]
        self.assertEqual(len(use), 1, c)
        w = _w(out, use[0]["w"])
        # the first logon at or after the exposure is occurrence 17: its own proof, beyond a 16-item preview
        self.assertEqual((w["obs"], w["t"], w["ref"], w["proof"]), ("O_USE", 3020.0, "auth:ev17", "stored"))

    def test_rare_witness_on_another_source_keeps_its_source_and_proof(self):
        obs = [_exposed(), _logon("O_RARE", 1500.0, source="vpn · log", host="gw01.example",
                                  occurrences=[(1500.0, 1500.0, 1, "sample_ev:rare1")])]
        out = _claims(_model(obs, [_enables("O_EXP", "O_RARE")], "O_EXP"))
        w = _w(out, [e for e in _by_kind(out, "use")[0]["support"] if e["role"] == "account logon"][0]["w"])
        self.assertEqual((w["source"], w["ref"]), ("vpn · log", "sample_ev:rare1"))

    def test_reset_opposes_use_and_a_failed_logon_does_not(self):
        rev = {"obs_id": "O_REV", "kind": "revocation", "revocation_kind": "password_reset", "subject_typ": "account",
               "subject_val": "acct_a", "target_typ": "account", "target_val": "acct_a", "source": "dir · audit",
               "time_kind": "point", "t0": 2000.0, "t1": 2000.0, "outcome": "effect",
               "occurrences": [(2000.0, 2000.0, 1, "auth:rst1")], "summary": "password_reset: acct_a"}
        obs = [_exposed(time_kind="valid_interval", t1=9000.0, revoked_at=2000.0, revoked_kind="password_reset"),
               rev, _logon("O_FAIL", 3000.0, outcome="failed", occurrences=[(3000.0, 3000.0, 1, "auth:f1")])]
        out = _claims(_model(obs, [_enables("O_EXP", "O_FAIL")], "O_EXP"))
        c = _by_kind(out, "use")[0]
        self.assertEqual(c["status"], "against")
        opp = {(e["role"], _w(out, e["w"])["obs"], _w(out, e["w"])["ref"]) for e in c["oppose"]}
        self.assertEqual(opp, {("reset", "O_REV", "auth:rst1")})
        self.assertEqual(c["text"], "The password of acct_a (K1) was reset after it was exposed")   # no logon claimed
        self.assertNotIn("account logon", {e["role"] for e in c["support"]})

    def test_witness_without_kept_proof_is_marked_unavailable(self):
        # a two-event span: its last event's own row is not kept, and no store can read it back
        obs = [_exposed(t=2010.0), _logon("O_USE", 0, occ=[(2000.0, 2050.0, 2, "auth:first")])]
        out = _claims(_model(obs, [_enables("O_EXP", "O_USE")], "O_EXP"))
        w = _w(out, [e for e in _by_kind(out, "use")[0]["support"] if e["role"] == "account logon"][0]["w"])
        self.assertEqual((w["t"], w["ref"], w["proof"]), (2050.0, "", "unavailable"))


class RequestAndExecutionTest(unittest.TestCase):
    def _obs(self, outcome):
        from voyager.analyzers.incident import temporal
        return [
            {"obs_id": "O_REQ", "kind": "http", "subject_typ": "ip", "subject_val": "198.51.100.40",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access", "time_kind": "point",
             "t0": 1000.0, "t1": 1000.0, "outcome": outcome, "occurrences": [(1000.0, 1000.0, 1, "sample_ev:r1")],
             "summary": "Request to /admin"},
            {"obs_id": "O_RUN", "kind": "execution", "seen": "ran", "subject_typ": "host", "subject_val": "web01.example",
             "target_typ": "host", "target_val": "web01.example", "source": "os · audit", "time_kind": "point",
             "t0": 1200.0, "t1": 1200.0, "outcome": temporal.OUTCOME_EFFECT,
             "occurrences": [(1200.0, 1200.0, 1, "sample_ev:x1")], "summary": "Command ran"},
        ]

    def test_request_only_is_not_execution_even_with_a_later_command_nearby(self):
        from voyager.analyzers.incident import temporal
        out = _claims(_model(self._obs(temporal.OUTCOME_TRANSPORT_SUCCESS),
                             [_enables("O_REQ", "O_RUN", ent="host:web01.example")], "O_REQ"))
        req = _by_kind(out, "request")
        self.assertEqual([c["status"] for c in req], ["not shown"])
        self.assertEqual([_w(out, e["w"])["obs"] for e in req[0]["support"]], ["O_REQ"])
        run = _by_kind(out, "execution")
        self.assertEqual(len(run), 1)
        self.assertNotIn("O_REQ", [_w(out, e["w"])["obs"] for e in run[0]["support"]])

    def test_request_with_an_observed_effect_leads_to_the_execution(self):
        from voyager.analyzers.incident import temporal
        out = _claims(_model(self._obs(temporal.OUTCOME_EFFECT),
                             [_enables("O_REQ", "O_RUN", ent="host:web01.example")], "O_REQ"))
        self.assertEqual(_by_kind(out, "request"), [])
        run = _by_kind(out, "execution")[0]
        self.assertEqual(run["status"], "shown")
        self.assertEqual([(e["role"], _w(out, e["w"])["obs"]) for e in run["support"]],
                         [("request", "O_REQ"), ("execution", "O_RUN")])


class VerdictTest(unittest.TestCase):
    def test_contradiction_is_stated_without_borrowing_rival_witnesses(self):
        obs = [_exposed(), _logon("O_USE", 1500.0, occurrences=[(1500.0, 1500.0, 1, "auth:u1")])]
        ev = _model(obs, [_enables("O_EXP", "O_USE")], "O_EXP")
        beh = {"explanations": [
            {"exp_id": "EXP-c", "kind": "compromise", "title": "Confirmed compromise activity", "verdict": "lead",
             "supporting_obs": ["O_USE"], "lead_obs": ["O_USE"], "confidence_reason": "logon with the password"},
            {"exp_id": "EXP-b", "kind": "benign", "title": "Routine or authorized operational activity",
             "verdict": "eliminated", "contradictions": ["observed exploitation"], "supporting_obs": []},
        ]}
        out = _claims(ev, beh)
        comp = next(c for c in out["claims"] if c["kind"] == "verdict" and c["exp"] == "EXP-c")
        ben = next(c for c in out["claims"] if c["kind"] == "verdict" and c["exp"] == "EXP-b")
        self.assertEqual((comp["status"], comp["oppose"]), ("shown", []))
        self.assertEqual(comp["support"][0]["reason"], "logon with the password")
        # the contradiction keeps no observation: it is stated by id, never backed by the rival's witnesses
        cm = {x["id"]: x["text"] for x in out["contradictions"]}
        self.assertEqual((ben["status"], ben["oppose"], [cm[cid] for cid in ben["contradictions"]]),
                         ("against", [], ["observed exploitation"]))
        self.assertEqual(len({w["id"] for w in out["witnesses"]}), len(out["witnesses"]))

    def test_eliminated_explanation_is_never_shown(self):
        obs = [_exposed(), _logon("O_USE", 1500.0, occurrences=[(1500.0, 1500.0, 1, "auth:u1")])]
        beh = {"explanations": [{"exp_id": "EXP-c", "kind": "compromise", "title": "Compromise", "verdict": "eliminated",
                                 "contradictions_json": '["the logon came from the usual workstation"]',
                                 "supporting_obs_json": '["O_USE"]'}]}
        out = _claims(_model(obs, [_enables("O_EXP", "O_USE")], "O_EXP"), beh)
        self.assertEqual([c["status"] for c in out["claims"] if c["kind"] == "verdict"], ["against"])


class ScopedContradictionTest(unittest.TestCase):
    """(h): a contradiction the behaviour engine scopes to its own observations opposes on exactly those witnesses."""

    def test_benign_contradiction_keeps_the_effect_observations_of_its_kind(self):
        from voyager.analyzers.incident import behaviour, temporal
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()
        t0 = 1700140000.0
        ev_m = {"anchor_id": "O1", "observations": [
            {"obs_id": "O1", "kind": "cred_access", "subject_typ": "host", "subject_val": "srv01.example",
             "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example", "source": "os · audit",
             "time_kind": "point", "t0": t0, "t1": t0, "proof_refs": ["hit:1"], "outcome": temporal.OUTCOME_EFFECT,
             "summary": "Credential store read"}],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False}}
        out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_m, {})
        ben = next(e for e in out["explanations"] if e["kind"] == "benign")
        texts = json.loads(ben["contradictions_json"])
        scoped = json.loads(ben["meta_json"])["contradiction_obs"]
        self.assertEqual(len(scoped), len(texts))
        self.assertEqual(scoped[0], ["O1"])

    def test_two_kinds_of_one_raw_event_keep_their_own_observations(self):
        """Audit B4: one proof shared by a credential access and an exfiltration on one source is one origin, yet
        each contradiction keeps only the observation of its own kind."""
        from voyager.analyzers.incident import behaviour, temporal
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()
        t0 = 1700140000.0

        def ob(oid, kind, summary):
            return {"obs_id": oid, "kind": kind, "subject_typ": "host", "subject_val": "srv01.example",
                    "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                    "source": "os · audit", "time_kind": "point", "t0": t0, "t1": t0, "proof_refs": ["hit:1"],
                    "outcome": temporal.OUTCOME_EFFECT, "summary": summary}
        ev_m = {"anchor_id": "O1", "observations": [ob("O1", "cred_access", "Credential store read"),
                                                     ob("O2", "exfil", "Archive sent out")],
                "aliases": [], "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False}}
        out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_m, {})
        ben = next(e for e in out["explanations"] if e["kind"] == "benign")
        texts = json.loads(ben["contradictions_json"])
        scoped = dict(zip(texts, json.loads(ben["meta_json"])["contradiction_obs"]))
        self.assertEqual([v for k, v in scoped.items() if "credential dumping" in k], [["O1"]])
        self.assertEqual([v for k, v in scoped.items() if "exfiltration" in k], [["O2"]])

    def test_scoped_contradiction_opposes_on_the_same_witness_the_rival_shows(self):
        obs = [_exposed(), _logon("O_USE", 1500.0, occurrences=[(1500.0, 1500.0, 1, "auth:u1")])]
        ev = _model(obs, [_enables("O_EXP", "O_USE")], "O_EXP")
        beh = {"explanations": [
            {"exp_id": "EXP-c", "kind": "compromise", "title": "Compromise", "verdict": "lead",
             "supporting_obs": ["O_USE"]},
            {"exp_id": "EXP-b", "kind": "benign", "title": "Routine", "verdict": "eliminated",
             "contradictions_json": '["logon after lockout", "stated only"]',
             "meta_json": json.dumps({"contradiction_obs": [["O_USE"], []]})},
        ]}
        out = _claims(ev, beh)
        comp = next(c for c in out["claims"] if c.get("exp") == "EXP-c")
        ben = next(c for c in out["claims"] if c.get("exp") == "EXP-b")
        cm = {x["id"]: x["text"] for x in out["contradictions"]}
        self.assertEqual([(e["role"], cm[e["contradiction"]]) for e in ben["oppose"]],
                         [("contradicts", "logon after lockout")])
        self.assertEqual(ben["oppose"][0]["w"], comp["support"][0]["w"])        # one witness, both polarities
        self.assertEqual([cm[cid] for cid in ben["contradictions"]], ["stated only"])  # no witness kept: stated by id


class CrossReferenceTest(unittest.TestCase):
    """E(h): the workbook's Claims sheet and the PDF cite the same claim, witness and gap ids."""

    def test_one_row_per_witness_contradiction_and_gap_shared_by_workbook_and_pdf(self):
        from voyager.analyzers.incident import claims as cl, pdf_report
        claims = [{"id": "C1", "kind": "use", "status": "possible", "text": "password of jdoe (K1) used",
                   "support": [{"w": "W1", "role": "exposure"}], "oppose": [{"w": "W2", "role": "contradicts",
                                                                             "reason": "reset before use"}],
                   "contradictions": ["stated only"], "gaps": ["G1"]}]
        wits = [{"id": "W1", "obs": "o1", "t": 1700000000, "source": "web", "eps": ["E1"], "proof": "hit:1"},
                {"id": "W2", "obs": "o2", "t": 1700003600, "source": "dir", "eps": [], "proof": "auth:2"}]
        gaps = [{"id": "G1", "source": "os · auth", "window": [1700000000, 1700007200], "state": "not pulled",
                 "need": "a logon of jdoe after the exposure", "cost": "pull os · auth for this window"}]
        rows = list(cl.xref(claims, wits, gaps))
        self.assertEqual([(r[4], r[5]) for r in rows],
                         [("supports", "W1"), ("opposes", "W2"), ("opposes", ""), ("would settle", "G1")])
        self.assertEqual(len(rows[0]), len(cl.XREF_COLS))
        html, n = pdf_report._sec_claims({"claims": claims, "witnesses": wits, "gaps": gaps}, lambda s: s)
        self.assertEqual(n, 1)
        for ref in ("C1", "W1", "W2", "G1", "reset before use", "stated only", "not pulled"):
            self.assertIn(ref, html)
        self.assertEqual(pdf_report._sec_claims({}, lambda s: s), ("", 0))

    def test_the_python_pdf_states_each_claim_and_all_of_its_evidence(self):
        """Audit A4: the fallback PDF names the claim with its text once and never clips a long reason."""
        from voyager.analyzers.incident import pdf_binary
        from tests.test_pdf_sections import pdf_pages_text, snap
        why = " ".join(["the logon came from a host the account never used before"] * 12) + " closingword"
        s = snap()
        s["claims"] = [{"id": "C1", "kind": "use", "status": "possible", "text": "password of jdoe used uniqueclaim",
                        "support": [{"w": "W1", "reason": why}]}]
        s["witnesses"] = [{"id": "W1", "obs": "o1", "t": 1700000000, "source": "web", "proof": "hit:1"}]
        _, text = pdf_pages_text(pdf_binary.build_pure_python_pdf("Case", s, creds=[]))
        self.assertEqual(text.count(b"uniqueclaim"), 1)
        self.assertIn(b"closingword", text)


class AuditRegressionTest(unittest.TestCase):
    def test_account_activity_after_exposure_is_not_use_of_the_password(self):
        from voyager.analyzers.incident import temporal
        run = {"obs_id": "O_ACT", "kind": "execution", "seen": "ran", "subject_typ": "account", "subject_val": "acct_a",
               "target_typ": "host", "target_val": "app01.example", "source": "os · audit", "time_kind": "point",
               "t0": 1500.0, "t1": 1500.0, "outcome": temporal.OUTCOME_EFFECT,
               "occurrences": [(1500.0, 1500.0, 1, "sample_ev:a1")], "summary": "Command ran"}
        out = _claims(_model([_exposed(), run], [_enables("O_EXP", "O_ACT")], "O_EXP"))
        c = _by_kind(out, "use")[0]
        self.assertEqual(c["status"], "possible", c)
        self.assertEqual({e["role"] for e in c["support"]}, {"exposure", "account activity"})

    def test_password_reset_does_not_oppose_a_token(self):
        rev = {"obs_id": "O_REV", "kind": "revocation", "revocation_kind": "password_reset", "subject_typ": "account",
               "subject_val": "acct_a", "target_typ": "account", "target_val": "acct_a", "source": "dir · audit",
               "time_kind": "point", "t0": 2000.0, "t1": 2000.0, "outcome": "effect",
               "occurrences": [(2000.0, 2000.0, 1, "auth:rst1")], "summary": "password_reset: acct_a"}
        out = _claims(_model([_exposed(cred_kind="token", summary="Credential exposed (Token)"), rev], [], "O_EXP"))
        c = _by_kind(out, "use")[0]
        self.assertIn("token of acct_a", c["text"])
        self.assertEqual((c["status"], c["oppose"]), ("not shown", []))

    def test_a_token_is_ended_only_by_its_own_session(self):
        def rev(oid, sess, t):
            return {"obs_id": oid, "kind": "revocation", "revocation_kind": "session_revoked", "session_id": sess,
                    "subject_typ": "account", "subject_val": "acct_a", "target_typ": "account", "target_val": "acct_a",
                    "source": "idp · audit", "time_kind": "point", "t0": t, "t1": t, "outcome": "effect",
                    "occurrences": [(t, t, 1, f"auth:{oid}")], "summary": "session_revoked: acct_a"}
        exp = _exposed(cred_kind="token", session_id="sess-a")
        other = _claims(_model([exp, rev("O_RB", "sess-b", 2000.0)], [], "O_EXP"))
        self.assertEqual(_by_kind(other, "use")[0]["oppose"], [])
        own = _by_kind(_claims(_model([exp, rev("O_RA", "sess-a", 2000.0)], [], "O_EXP")), "use")[0]
        self.assertEqual((own["status"], [e["role"] for e in own["oppose"]]), ("against", ["revoked with its session"]))
        self.assertEqual(own["text"], "The token of acct_a (K1) was revoked with its session after it was exposed")

    def test_a_failed_neighbour_does_not_oppose_a_request(self):
        from voyager.analyzers.incident import temporal
        req = RequestAndExecutionTest._obs(None, temporal.OUTCOME_TRANSPORT_SUCCESS)[0]
        fail = _logon("O_FAIL", 1100.0, outcome="failed", host="web01.example",
                      occurrences=[(1100.0, 1100.0, 1, "auth:f1")])
        link = {"link_id": "L9", "from_obs": "O_REQ", "to_obs": "O_FAIL", "edge_kind": "context",
                "shared_entity": "host:web01.example"}
        out = _claims(_model([req, fail], [link], "O_REQ"))
        self.assertEqual([c["oppose"] for c in _by_kind(out, "request")], [[]])

    def test_a_logon_before_an_execution_is_named_a_logon_not_a_request(self):
        from voyager.analyzers.incident import temporal
        run = RequestAndExecutionTest._obs(None, temporal.OUTCOME_EFFECT)[1]
        lg = _logon("O_LG", 1100.0, host="web01.example", occurrences=[(1100.0, 1100.0, 1, "auth:l1")])
        out = _claims(_model([lg, run], [_enables("O_LG", "O_RUN", ent="host:web01.example")], "O_LG"))
        roles = [(e["role"], _w(out, e["w"])["obs"]) for e in _by_kind(out, "execution")[0]["support"]]
        self.assertEqual(roles, [("logon", "O_LG"), ("execution", "O_RUN")])

    def test_a_shared_hop_takes_its_own_destination_decision(self):
        from voyager.analyzers.incident import claims
        hop_a = {"from_obs": "O_EXP", "to_obs": "O_A", "t0": 1500.0, "reason": "logon", "edge_kind": "enables"}
        hop_b = {"from_obs": "O_A", "to_obs": "O_B", "t0": 1600.0, "reason": "next", "edge_kind": "enables"}
        ev = {"observations": [_exposed(), _logon("O_A", 1500.0, occurrences=[(1500.0, 1500.0, 1, "auth:a")]),
                               _logon("O_B", 1600.0, host="db01.example", occurrences=[(1600.0, 1600.0, 1, "auth:b")])],
              "inference": {"hypotheses": {      # the downstream path, read first, is only plausible
                  "O_B": {"status": "plausible", "hops": [hop_a, hop_b]},
                  "O_A": {"status": "confirmed", "hops": [hop_a]}}}}
        c = _by_kind(claims.build(ev), "use")[0]
        self.assertEqual([e["role"] for e in c["support"]], ["exposure", "account logon"])

    def test_no_temporal_model_makes_no_claims(self):
        from voyager.analyzers.incident import claims
        self.assertEqual(claims.build(None, creds=[{"ref": "K1", "t0": 1.0}]), {"claims": [], "witnesses": []})

    def test_unnamed_credential_use_is_not_examined(self):
        from voyager.analyzers.incident import claims
        out = claims.build(_model([_exposed()], [], "O_EXP"), creds=[{"ref": "K9", "t0": 1200.0, "account": ""}])
        c = [c for c in _by_kind(out, "use") if c["cred"] == "K9"][0]
        self.assertEqual(c["status"], "not examined")
        self.assertNotIn("no use", c["text"])


class ProductionStoreTest(unittest.TestCase):
    def test_exact_interior_witness_from_the_store_and_no_secret_in_claims(self):
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        con = sqlite3.connect(ed / "mapper.db")
        auth_store.create(con)
        base_t = 1700040600.0
        sid = "S-1-5-21-9000-1001"

        def ev(dt, key):
            return (base_t + dt, key, {
                "t": base_t + dt, "sourcetype": "win · sec", "host": "db01.example", "target_host": "db01.example",
                "kind": "logon", "account": "CORP\\svc_scope", "target": "CORP", "sid": sid, "code": "4624 0x0",
                "result": "success", "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": ""})
        rows = [ev(0.0, "t_l_0"), ev(25.0, "t_l_25"), ev(50.0, "t_l_50")]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_sc/raw/win__sec", base_t, base_t + 50.0, len(rows), blob))
        con.commit()
        con.close()
        model = {"creds": [{
            "n": "K1", "value": "ScopePass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
            "account": "CORP\\svc_scope", "sid": sid, "session_id": "0x111", "fields": ["password field"],
            "channels": ["log"], "sources": ["win · sec"], "hosts": ["web01.example"],
            "t0": base_t + 20.0, "t1": base_t + 20.0, "events": 1, "steps": [], "hits": [], "runs": []}],
            "steps": [], "context": []}
        assess = {"by_ref": {"K1": {"tier": "compromise", "cred_type": "Password"}}, "credentials": [],
                  "blast_radius": []}
        ev_in = temporal.extract_production_evidence(ed, {}, model, [], [], assess, ["web01.example"],
                                                     anchor_override="web01.example")
        ev_model = temporal.build_temporal_model(
            ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"], aliases=ev_in["aliases"],
            compromised_hosts=ev_in["compromised_hosts"], witness_resolver=ev_in["witness_resolver"])
        out = _claims(ev_model)
        uses = [e for c in _by_kind(out, "use") for e in c["support"] if e["role"] == "account logon"]
        landed = {(_w(out, e["w"])["t"], _w(out, e["w"])["ref"]) for e in uses}
        self.assertIn((base_t + 25.0, "auth:t_l_25"), landed, out)
        self.assertNotIn("ScopePass99!", json.dumps(out))


if __name__ == "__main__":
    unittest.main()
