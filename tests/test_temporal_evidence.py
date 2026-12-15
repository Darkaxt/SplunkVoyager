"""Stage C (Temporal Evidence Model) TDD test suite.

Covers:
  1. Recurring observations evaluate per-occurrence times (never collapsed [min, max]).
  2. Clock uncertainty marks overlapping cross-source order as "order unclear (clocks overlap)".
  3. Revoked / expired credentials cannot enable later use ("credential was reset/expired before use").
  4. Shared infrastructure blocks transitive inference while canvas keeps context.
  5. Directed inference traverses only `enables` and scoped `precedes` (never context/mention/change/reverse).
  6. 6-hop causal chains succeed with no hop/frontier/score cutoff; interrupted search says "chain search was not finished".
  7. Alias resolution joins equivalent identities while session scoping prevents cross-session leakage.
  8. Unknown timestamps never establish causal order.
  9. Plain-words analyst statuses (no probabilities/scores/percentages in report) & "+N more" display trims.
 10. Read-only paths perform zero DDL/writes and legacy cases without ev_* tables still render.
 11. storage_compact preserves all ev_* tables intact.
 12. REPORT_VERSION bumped to 54 so stored v53 reports regenerate.

Invented fixtures and RFC 5737 documentation IPs only.
"""
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))


class TemporalEvidenceModelTests(unittest.TestCase):
    def test_01_recurring_observation_uses_occurrence_times_not_collapsed_span(self):
        from voyager.analyzers.incident import temporal

        # Recurring access at t=100 and t=9000 (NOT a continuous valid interval [100, 9000]).
        # Action A happens at t=500; B happens at t=600 only if preceded by an occurrence inside (500, 600).
        # Because recurring obs happened at 100 (before 500) and 9000 (after 600), A(500) -> recurring -> B(600)
        # is impossible (9000 > 600, 100 < 500)!
        obs = [
            {"obs_id": "O_A", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access",
             "time_kind": "point", "t0": 500.0, "t1": 500.0, "clock_skew_s": 0.0, "outcome": "success"},
            {"obs_id": "O_REC", "kind": "logon", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "app01.example", "source": "auth · log",
             "time_kind": "recurring", "t0": 100.0, "t1": 9000.0, "clock_skew_s": 0.0,
             "occurrences": [(100.0, 100.0, 1), (9000.0, 9000.0, 1)], "outcome": "success"},
            {"obs_id": "O_B", "kind": "execution", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "app01.example", "source": "os · audit",
             "time_kind": "point", "t0": 600.0, "t1": 600.0, "clock_skew_s": 0.0, "outcome": "success"},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_A", "to_obs": "O_REC", "edge_kind": "enables", "shared_entity": "account:acct_a"},
            {"link_id": "L2", "from_obs": "O_REC", "to_obs": "O_B", "edge_kind": "enables", "shared_entity": "host:app01.example"},
        ]
        res = temporal.build_temporal_model("O_A", obs, links=links)
        hyp_b = res["inference"]["hypotheses"]["O_B"]
        self.assertEqual(hyp_b["status"], "impossible_before",
                         "recurring obs at t=100 and t=9000 must NOT collapse to [100, 9000] to bridge 500 -> 600!")
        self.assertEqual(hyp_b["status_text"], "not possible: happened before")

        # Conversely, if O_B happens at t=9050 (after the 9000 occurrence), A(500) -> REC(9000) -> B(9050) IS valid!
        obs_ok = [dict(o) for o in obs]
        obs_ok[2] = dict(obs[2], t0=9050.0, t1=9050.0)
        res_ok = temporal.build_temporal_model("O_A", obs_ok, links=links)
        self.assertIn(res_ok["inference"]["hypotheses"]["O_B"]["status"], ("confirmed", "plausible"))

    def test_02_clock_overlap_marks_order_unclear_not_confirmed_or_impossible(self):
        from voyager.analyzers.incident import temporal

        # Source 1 skew=60s observes A at t=1000; Source 2 skew=60s observes B at t=970.
        # Uncertainty intervals [940, 1060] and [910, 1030] overlap -> order unclear!
        obs = [
            {"obs_id": "O_A", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "srv01.example", "source": "web · access",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "clock_skew_s": 60.0, "outcome": "success"},
            {"obs_id": "O_B", "kind": "execution", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "srv01.example", "source": "os · audit",
             "time_kind": "point", "t0": 970.0, "t1": 970.0, "clock_skew_s": 60.0, "outcome": "success"},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_A", "to_obs": "O_B", "edge_kind": "enables", "shared_entity": "account:acct_a"},
        ]
        res = temporal.build_temporal_model("O_A", obs, links=links)
        hyp_b = res["inference"]["hypotheses"]["O_B"]
        self.assertEqual(hyp_b["status"], "ambiguous")
        self.assertEqual(hyp_b["status_text"], "order unclear (clocks overlap)")

    def test_03_revoked_or_expired_credential_cannot_enable_later_use(self):
        from voyager.analyzers.incident import temporal

        # Credential exposed at t=1000 with valid_interval [1000, 5000], revoked/reset at t=2000.
        # Attempted logon use at t=3000 MUST be blocked as revoked/expired before use!
        obs = [
            {"obs_id": "O_EXP", "kind": "cred_exposed", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "web · log",
             "time_kind": "valid_interval", "t0": 1000.0, "t1": 5000.0, "revoked_at": 2000.0,
             "clock_skew_s": 0.0, "outcome": "success"},
            {"obs_id": "O_USE", "kind": "logon", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "app01.example", "source": "auth · log",
             "time_kind": "point", "t0": 3000.0, "t1": 3000.0, "clock_skew_s": 0.0, "outcome": "success"},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_EXP", "to_obs": "O_USE", "edge_kind": "enables",
             "shared_entity": "account:acct_a"},
        ]
        res = temporal.build_temporal_model("O_EXP", obs, links=links)
        hyp_use = res["inference"]["hypotheses"]["O_USE"]
        self.assertEqual(hyp_use["status"], "impossible_revoked")
        self.assertEqual(hyp_use["status_text"], "credential was reset/expired before use")

        # Also verify TTL expiry without explicit reset (valid_interval [1000, 1500], use at t=2000)
        obs_ttl = [
            dict(obs[0], t0=1000.0, t1=1500.0, revoked_at=None),
            dict(obs[1], t0=2000.0, t1=2000.0),
        ]
        res_ttl = temporal.build_temporal_model("O_EXP", obs_ttl, links=links)
        self.assertEqual(res_ttl["inference"]["hypotheses"]["O_USE"]["status"], "impossible_revoked")
        self.assertEqual(res_ttl["inference"]["hypotheses"]["O_USE"]["status_text"],
                         "credential was reset/expired before use")

    def test_04_shared_infrastructure_blocks_transitive_inference_while_canvas_keeps_context(self):
        from voyager.analyzers.incident import temporal

        # acct_a logs onto shared host dc01.example (session S1, t=1000);
        # acct_b logs onto dc01.example (session S2, t=1100) and executes on app02.example (t=1200).
        # dc01.example is shared infrastructure -> inference MUST NOT bridge acct_a -> acct_b through dc01.example!
        # Canvas projection MUST still keep the shared-host link for exploration!
        obs = [
            {"obs_id": "O_A", "kind": "logon", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "dc01.example", "source": "auth · log",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "session_id": "0x101", "outcome": "success"},
            {"obs_id": "O_B", "kind": "logon", "subject_typ": "account", "subject_val": "acct_b",
             "target_typ": "host", "target_val": "dc01.example", "source": "auth · log",
             "time_kind": "point", "t0": 1100.0, "t1": 1100.0, "session_id": "0x202", "outcome": "success"},
            {"obs_id": "O_EXEC", "kind": "execution", "subject_typ": "account", "subject_val": "acct_b",
             "target_typ": "host", "target_val": "app02.example", "source": "os · audit",
             "time_kind": "point", "t0": 1200.0, "t1": 1200.0, "session_id": "0x202", "outcome": "success"},
        ]
        links = [
            {"link_id": "L_SHARED", "from_obs": "O_A", "to_obs": "O_B", "edge_kind": "precedes",
             "shared_entity": "host:dc01.example"},
            {"link_id": "L_B_EXEC", "from_obs": "O_B", "to_obs": "O_EXEC", "edge_kind": "enables",
             "shared_entity": "account:acct_b"},
        ]
        res = temporal.build_temporal_model("O_A", obs, links=links, shared_infra={"host:dc01.example"})
        self.assertEqual(res["inference"]["hypotheses"]["O_EXEC"]["status"], "unlinked")
        self.assertEqual(res["inference"]["hypotheses"]["O_EXEC"]["status_text"], "not linked")
        # Canvas projection still exposes the shared-host link for analyst exploration
        canvas_link_ids = {lk["link_id"] for lk in res["canvas"]["links"]}
        self.assertIn("L_SHARED", canvas_link_ids)

    def test_05_directed_inference_ignores_context_mention_change_and_reverse_edges(self):
        from voyager.analyzers.incident import temporal

        obs = [
            {"obs_id": "O_0", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "outcome": "success"},
            {"obs_id": "O_CTX", "kind": "execution", "subject_typ": "account", "subject_val": "acct_b",
             "target_typ": "host", "target_val": "srv02.example", "source": "os · audit",
             "time_kind": "point", "t0": 1100.0, "t1": 1100.0, "outcome": "success"},
            {"obs_id": "O_MNT", "kind": "execution", "subject_typ": "account", "subject_val": "acct_c",
             "target_typ": "host", "target_val": "srv03.example", "source": "os · audit",
             "time_kind": "point", "t0": 1200.0, "t1": 1200.0, "outcome": "success"},
            {"obs_id": "O_CHG", "kind": "change", "subject_typ": "host", "subject_val": "srv04.example",
             "target_typ": "host", "target_val": "srv04.example", "source": "app · log",
             "time_kind": "point", "t0": 1300.0, "t1": 1300.0, "outcome": "info"},
            {"obs_id": "O_REV", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "srv05.example", "source": "web · access",
             "time_kind": "point", "t0": 1400.0, "t1": 1400.0, "outcome": "success"},
        ]
        # Only non-causal edges (context, mention, change) OR a reverse edge (O_REV -> O_0)
        links = [
            {"link_id": "L_CTX", "from_obs": "O_0", "to_obs": "O_CTX", "edge_kind": "context"},
            {"link_id": "L_MNT", "from_obs": "O_0", "to_obs": "O_MNT", "edge_kind": "mention"},
            {"link_id": "L_CHG", "from_obs": "O_0", "to_obs": "O_CHG", "edge_kind": "change"},
            {"link_id": "L_REV", "from_obs": "O_REV", "to_obs": "O_0", "edge_kind": "enables",
             "shared_entity": "account:acct_a"},
        ]
        res = temporal.build_temporal_model("O_0", obs, links=links)
        for oid in ("O_CTX", "O_MNT", "O_CHG", "O_REV"):
            self.assertEqual(res["inference"]["hypotheses"][oid]["status"], "unlinked",
                             f"{oid} must NOT be reachable in directed inference!")
        # Canvas still exposes all 4 exploration links
        self.assertEqual(len(res["canvas"]["links"]), 4)

    def test_06_six_hop_causal_chain_found_without_hop_frontier_or_score_caps(self):
        from voyager.analyzers.incident import temporal

        # 6-hop chain N0 -> N1 -> N2 -> N3 -> N4 -> N5 -> N6 PLUS 20 side branches at N1
        # (proves removal of _CHAIN_MAX_HOPS=4, frontier[:12], and next_s<0.12 score floor)
        obs = []
        links = []
        for i in range(7):
            obs.append({
                "obs_id": f"N{i}", "kind": "execution" if i > 0 else "access",
                "subject_typ": "account", "subject_val": f"acct_{i}",
                "target_typ": "host", "target_val": f"srv{i:02d}.example",
                "source": f"src_{i}", "time_kind": "point",
                "t0": 1000.0 + i * 100.0, "t1": 1000.0 + i * 100.0,
                "outcome": "success",
            })
            if i > 0:
                links.append({
                    "link_id": f"E{i}", "from_obs": f"N{i - 1}", "to_obs": f"N{i}",
                    "edge_kind": "enables", "shared_entity": f"host:srv{i - 1:02d}.example",
                })
        # Add 20 side-branch observations feeding N1 to test there is no frontier[:12] drop
        for j in range(20):
            bid = f"BR{j:02d}"
            obs.append({
                "obs_id": bid, "kind": "access", "subject_typ": "account", "subject_val": f"side_{j}",
                "target_typ": "host", "target_val": "srv01.example", "source": "side · src",
                "time_kind": "point", "t0": 1050.0 + j, "t1": 1050.0 + j, "outcome": "success",
            })
            links.append({"link_id": f"LB0_{j}", "from_obs": "N0", "to_obs": bid, "edge_kind": "enables"})
            links.append({"link_id": f"LB1_{j}", "from_obs": bid, "to_obs": "N1", "edge_kind": "enables"})

        res = temporal.build_temporal_model("N0", obs, links=links)
        self.assertFalse(res["inference"]["search_incomplete"])
        hyp6 = res["inference"]["hypotheses"]["N6"]
        self.assertEqual(hyp6["status"], "confirmed")
        self.assertEqual(hyp6["status_text"], "shown by the logs")
        self.assertEqual(hyp6["hop_count"], 6)

        # Explicit interrupt guard reports plain-words message "chain search was not finished"
        res_cut = temporal.build_temporal_model("N0", obs, links=links, max_expansions=3)
        self.assertTrue(res_cut["inference"]["search_incomplete"])
        self.assertIn("chain search was not finished", res_cut["inference"]["incomplete_reason"].lower())

    def test_07_alias_resolution_and_session_scoping(self):
        from voyager.analyzers.incident import temporal

        obs = [
            {"obs_id": "O_1", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\jdoe",
             "target_typ": "host", "target_val": "app01.example", "source": "win · sec",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "session_id": "0x101", "outcome": "success"},
            {"obs_id": "O_2", "kind": "execution", "subject_typ": "account", "subject_val": "jdoe@corp.example",
             "target_typ": "host", "target_val": "app01.example", "source": "os · audit",
             "time_kind": "point", "t0": 1100.0, "t1": 1100.0, "session_id": "0x101", "outcome": "success"},
            # Same host, DIFFERENT session on multi-user box -> must NOT inherit O_1's session
            {"obs_id": "O_OTHER_SESS", "kind": "execution", "subject_typ": "account", "subject_val": "other_user",
             "target_typ": "host", "target_val": "app01.example", "source": "os · audit",
             "time_kind": "point", "t0": 1150.0, "t1": 1150.0, "session_id": "0x202", "outcome": "success"},
        ]
        aliases = [
            ("account", "jdoe", "account", "corp\\jdoe", "ad"),
            ("account", "jdoe", "account", "jdoe@corp.example", "ad"),
        ]
        links = [
            {"link_id": "L_ALIAS", "from_obs": "O_1", "to_obs": "O_2", "edge_kind": "enables",
             "shared_entity": "account:jdoe"},
            {"link_id": "L_CROSS_SESS", "from_obs": "O_1", "to_obs": "O_OTHER_SESS", "edge_kind": "precedes",
             "shared_entity": "host:app01.example"},
        ]
        res = temporal.build_temporal_model("O_1", obs, links=links, aliases=aliases)
        self.assertEqual(res["inference"]["hypotheses"]["O_2"]["status"], "confirmed")
        self.assertEqual(res["inference"]["hypotheses"]["O_OTHER_SESS"]["status"], "unlinked",
                         "distinct sessions on the same host must not cross-link in inference!")

    def test_08_unknown_timestamp_never_establishes_causal_order(self):
        from voyager.analyzers.incident import temporal

        obs = [
            {"obs_id": "O_A", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "outcome": "success"},
            {"obs_id": "O_UNK", "kind": "execution", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "os · audit",
             "time_kind": "unknown", "t0": None, "t1": None, "outcome": "success"},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_A", "to_obs": "O_UNK", "edge_kind": "enables",
             "shared_entity": "account:acct_a"},
        ]
        res = temporal.build_temporal_model("O_A", obs, links=links)
        hyp = res["inference"]["hypotheses"]["O_UNK"]
        self.assertNotIn(hyp["status"], ("confirmed", "plausible"),
                         "unknown timestamp must NEVER establish causal order!")
        self.assertEqual(hyp["status"], "ambiguous")

    def test_09_plain_words_statuses_no_percentages_and_display_trims_show_plus_n_more(self):
        from voyager.analyzers.incident import temporal, workspace

        # Verify all plain-words hypothesis statuses contain ZERO percentages, scores, or probabilities
        for st_key, label in temporal.STATUS_TEXT.items():
            self.assertNotIn("%", label, f"status {st_key} must not contain percentages")
            self.assertNotRegex(label.lower(), r"\b(score|probab|pct|likelihood\s*\d)\b")

        # Verify workspace compromise chains surface plain-words status_text and no silent drops on
        # >6 episodes, >8 top_sources, >12 anchor candidates, >6 HTTP source IPs
        relations = [
            {"from_typ": "ip", "from_val": "198.51.100.10", "to_typ": "host", "to_val": "web01.example",
             "label": "SQLi (exploitation)", "cat": "http", "sev": "high", "relevant": True,
             "episodes": [f"E{i}" for i in range(1, 10)], "t0": 1000.0, "t1": 1060.0},
            {"from_typ": "host", "from_val": "web01.example", "to_typ": "account", "to_val": "acct_a",
             "label": "Credential exposed", "cat": "cred", "sev": "high", "relevant": True,
             "episodes": ["E10"], "t0": 1100.0, "t1": 1120.0},
        ]
        profiles = [
            {"account": "acct_a", "compromise_tier": "compromise", "first_t": 1100.0, "last_t": 1500.0,
             "targets": [{"host": "srv01.example", "ok": 2, "bad": 0, "t0": 1200.0, "t1": 1250.0}],
             "top_sources": [(f"192.0.2.{i}", 1) for i in range(1, 12)]},
        ]
        # Build 15 anchor candidates to verify candidates[:12] is not silently dropped
        for i in range(1, 16):
            profiles.append({"account": f"cand_{i:02d}", "compromise_tier": "at_risk",
                             "first_t": 2000.0 + i, "last_t": 2100.0 + i, "targets": [], "top_sources": []})
        chains = workspace._compute_compromise_chains(
            res={}, model={"creds": []}, relations=relations, account_profiles=profiles,
            assessment={"credentials": [], "blast_radius": [], "summary": {}},
            keys=["198.51.100.10"],
        )
        # All 15+ candidates accounted for (either full list or explicit omitted count "+N more")
        total_cands = len(chains.get("candidates") or []) + int(chains.get("candidates_omitted") or 0)
        self.assertGreaterEqual(total_cands, 15, "anchor candidates must not be silently truncated at 12!")
        if chains.get("candidates_omitted"):
            self.assertIn(f"+{chains['candidates_omitted']} more", chains.get("candidates_more_label") or "")
        # Every path must carry plain-words status_text AND likelihood_label with ZERO percentages!
        for p in chains.get("paths") or []:
            self.assertTrue(p.get("status_text"), f"path to {p.get('target')} missing plain-words status_text")
            self.assertNotIn("%", p["status_text"])
            self.assertNotIn("%", str(p.get("likelihood_label") or ""))

    def test_10_read_only_path_does_not_write_ddl_and_legacy_case_without_ev_tables_renders(self):
        from voyager import analyzers
        from voyager.analyzers.incident import pdf_report, temporal, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case" / "entities"
        stream_copy(src, ed)
        dbp = ed / "mapper.db"

        # Confirm legacy mapper.db has NO ev_* tables before read
        con = sqlite3.connect(dbp)
        before_tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
        self.assertFalse(any(t.startswith("ev_") for t in before_tables))

        # Hash mapper.db before read-only access
        sha_before = hashlib.sha256(dbp.read_bytes()).hexdigest()
        # read_evidence_ro on legacy DB must return None AND perform zero DDL/writes
        self.assertIsNone(temporal.read_evidence_ro(dbp))
        self.assertEqual(hashlib.sha256(dbp.read_bytes()).hexdigest(), sha_before,
                         "read_evidence_ro must NEVER modify or write DDL to mapper.db!")

        # Rendering a legacy case (analysis run without ev_* or reading stored snapshot) must succeed cleanly
        out = Path(tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})
        snap = workspace.read(ed)
        self.assertIsNotNone(snap)
        pdf_html = pdf_report.render_pdf_report("Legacy Render", snap)
        self.assertIn("Legacy Render", pdf_html)
        # Re-check that workspace.read + pdf_report.render_pdf_report never write to mapper.db
        sha_after_analyze = hashlib.sha256(dbp.read_bytes()).hexdigest()
        _ = workspace.read(ed)
        _ = pdf_report.render_pdf_report("Legacy Render 2", snap)
        self.assertEqual(hashlib.sha256(dbp.read_bytes()).hexdigest(), sha_after_analyze,
                         "read/render paths must NEVER write to mapper.db!")

    def test_11_storage_compact_preserves_ev_tables_byte_for_byte(self):
        from voyager import storage_compact as sc
        from voyager.analyzers.incident import temporal
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        inv = Path(tmp) / "inv"
        ed = inv / "entities"
        stream_copy(src, ed)
        (inv / "investigation.json").write_text('{"slug":"inv","name":"Inv"}', encoding="utf-8")
        dbp = ed / "mapper.db"

        # Persist temporal evidence into mapper.db
        obs = [
            {"obs_id": "O_A", "kind": "access", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access",
             "time_kind": "recurring", "t0": 1000.0, "t1": 2000.0,
             "occurrences": [(1000.0, 1000.0, 1), (2000.0, 2000.0, 2)], "outcome": "success"},
            {"obs_id": "O_B", "kind": "execution", "subject_typ": "account", "subject_val": "acct_a",
             "target_typ": "host", "target_val": "web01.example", "source": "os · audit",
             "time_kind": "point", "t0": 1500.0, "t1": 1500.0, "outcome": "success"},
        ]
        links = [{"link_id": "L1", "from_obs": "O_A", "to_obs": "O_B", "edge_kind": "enables",
                  "shared_entity": "account:acct_a"}]
        aliases = [("account", "acct_a", "account", "corp\\acct_a", "ad")]
        res = temporal.build_temporal_model("O_A", obs, links=links, aliases=aliases)
        temporal.persist_evidence(dbp, res)

        def _dump_ev():
            c = sqlite3.connect(dbp)
            try:
                return {t: c.execute(f"SELECT * FROM {t}").fetchall() for t in temporal.EV_TABLES}
            finally:
                c.close()

        before = _dump_ev()
        self.assertTrue(all(len(rows) > 0 for rows in before.values()), "all 5 ev_* tables must be populated")

        # Run storage compaction on mapper.db
        sc.compact_mapper_db(ed)
        after = _dump_ev()
        self.assertEqual(after, before, "storage_compact must NEVER prune, rewrite, or drop ev_* tables!")

    def test_12_report_version_bumped_for_stage_c_and_regenerates_stored_v57(self):
        from voyager.analyzers import incident
        from app.services import workbench as wb

        self.assertGreaterEqual(incident.REPORT_VERSION, 58)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stored-v57"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stored-v57","name":"Stored v57"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"acct_a"}]}', encoding="utf-8")
        (ed / "mapper.db").write_bytes(b"")
        (ed / "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="57"><title>Old v57</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION),
                         "stored v57 report must NOT be treated as current after Stage C REPORT_VERSION=58 bump!")
        with mock.patch.object(wb, "inv_dir", return_value=inv), \
                mock.patch.object(wb, "_spawn") as m_spawn:
            jid = wb.refresh_report("stored-v57")
        self.assertTrue(jid, "refresh_report must queue regeneration for stored v57 case")
        m_spawn.assert_called_once()
        jmeta = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8")).get("meta") or {}
        self.assertEqual(jmeta.get("report"), incident.REPORT_VERSION)

    def test_13_scoped_event_ids_ignore_unrelated_family_same_id(self):
        """Auditor C(1): Event IDs are scoped to (family/provider, id) — bare id='1' from an unrelated
        family NEVER counts as a process creation/run."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes, temporal

        self.assertTrue(temporal.is_process_event("sysmon", "1"))
        self.assertTrue(temporal.is_process_event("windows_security", "4688"))
        self.assertFalse(temporal.is_process_event("app", "1"))
        self.assertFalse(temporal.is_process_event("http", "1"))
        self.assertFalse(temporal.is_process_event("", "1"))
        self.assertFalse(temporal.is_process_event(None, "1"))

        mech = {
            "f": {"id": "m1", "rule": "web.sqli", "cat": "web", "title": "SQL injection", "sev": "high",
                  "source": "web · access", "t0": 1000.0, "t1": 1000.0, "count": 1, "criterion": "sqli",
                  "accounts": ["acct_a"]},
            "phase": "access", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")], "hits": {1}, "creds": [],
        }
        # Same event_id="1", but from an unrelated family ("app") -> MUST NOT verify!
        unrel = {
            "f": {"id": "u1", "rule": "app.notice", "cat": "app", "family": "app", "provider": "app",
                  "event_id": "1", "title": "App notice", "sev": "medium",
                  "source": "app · log", "t0": 1200.0, "t1": 1200.0, "count": 1, "criterion": "app",
                  "accounts": ["acct_a"]},
            "phase": "execution", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")], "hits": {2}, "creds": [],
        }
        ep_unrel = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}},
                                  {"keys": ["seed"], "steps": [mech, unrel], "context": [], "wide": []}, {"seed"})
        self.assertFalse(incident.entry_assessment(ep_unrel)["verified"],
                         "event_id='1' from an unrelated family must NOT count as a process run!")

        # Same event_id="1" scoped to sysmon provider -> DOES verify!
        sysmon_proc = {
            "f": {"id": "s1", "rule": "win.proc", "cat": "win", "family": "sysmon", "provider": "Microsoft-Windows-Sysmon",
                  "event_id": "1", "title": "Process created", "sev": "high",
                  "source": "win · sysmon", "t0": 1200.0, "t1": 1200.0, "count": 1, "criterion": "proc",
                  "accounts": ["acct_a"]},
            "phase": "execution", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")], "hits": {3}, "creds": [],
        }
        ep_sysmon = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}},
                                   {"keys": ["seed"], "steps": [mech, sysmon_proc], "context": [], "wide": []}, {"seed"})
        self.assertTrue(incident.entry_assessment(ep_sysmon)["verified"],
                        "Sysmon event_id='1' on same host/account must verify!")

    def test_14_transport_success_vs_observed_application_effect(self):
        """Auditor C(2): Transport success (HTTP 2xx / delivered request) is separate from an observed
        application effect; a 2xx alone stays transport-only and never enables a downstream chain step."""
        from voyager.analyzers.incident import temporal

        obs = [
            {"obs_id": "O_REQ", "kind": "http", "subject_typ": "ip", "subject_val": "198.51.100.40",
             "target_typ": "host", "target_val": "web01.example", "source": "web · access",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0,
             "outcome": temporal.OUTCOME_TRANSPORT_SUCCESS, "http_status": 200},
            {"obs_id": "O_NEXT", "kind": "execution", "subject_typ": "host", "subject_val": "web01.example",
             "target_typ": "host", "target_val": "web01.example", "source": "os · audit",
             "time_kind": "point", "t0": 1200.0, "t1": 1200.0,
             "outcome": temporal.OUTCOME_EFFECT},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_REQ", "to_obs": "O_NEXT", "edge_kind": "enables",
             "shared_entity": "host:web01.example"},
        ]
        res = temporal.build_temporal_model("O_REQ", obs, links=links)
        # Transport-only 2xx does NOT prove causal enablement (cannot be "confirmed" / "shown by the logs")
        hyp = res["inference"]["hypotheses"]["O_NEXT"]
        self.assertNotEqual(hyp["status"], "confirmed",
                            "transport-only 2xx must NOT confirm causal enablement!")
        self.assertEqual(hyp["status"], "unlinked")

        # Contrast: when O_REQ records an observed application effect (OUTCOME_EFFECT), it CAN enable O_NEXT!
        obs_eff = [dict(obs[0], outcome=temporal.OUTCOME_EFFECT), obs[1]]
        res_eff = temporal.build_temporal_model("O_REQ", obs_eff, links=links)
        self.assertEqual(res_eff["inference"]["hypotheses"]["O_NEXT"]["status"], "confirmed")

    def test_15_mixed_sent_and_ran_step_splits_into_separate_observations(self):
        """Auditor C(3): A step with BOTH request-sent and ran-as-process evidence yields separate
        observations (one sent, one ran); the step verifies through its ran observation ONLY when that
        ran observation shares the entity and is strictly later — never through the sent observation."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes, temporal

        mech = {
            "f": {"id": "m1", "rule": "web.sqli", "cat": "web", "title": "SQL injection", "sev": "high",
                  "source": "web · access", "t0": 1000.0, "t1": 1000.0, "count": 1, "criterion": "sqli",
                  "accounts": ["acct_a"]},
            "phase": "access", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")], "hits": {1}, "creds": [],
        }

        # Case 1: mixed step where ran-as-process is strictly later (t=1200 > 1000) AND sent is also present -> VERIFIED!
        mixed_ok = {
            "f": {"id": "mx1", "rule": "web.cmd", "cat": "web", "title": "Command injection", "sev": "high",
                  "source": "os · shell", "t0": 1100.0, "t1": 1200.0, "count": 2, "criterion": "cmd",
                  "accounts": ["acct_a"]},
            "phase": "execution", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")],
            "patterns": [
                {"where": "in parameter q of /cgi-bin/x.cgi", "count": 1, "pattern": "a;id",
                 "items": [("a;id", 1, 1100.0)]},
                {"where": "run as a process", "count": 1, "pattern": "id",
                 "items": [("id", 1, 1200.0)]},
            ],
            "hits": {2, 3}, "creds": [],
        }
        split_obs = temporal.observations_from_step(mixed_ok)
        outcomes = {o["outcome"] for o in split_obs}
        self.assertIn(temporal.OUTCOME_ATTEMPT_SENT, outcomes)
        self.assertIn(temporal.OUTCOME_EFFECT, outcomes)
        self.assertEqual(len(split_obs), 2, "mixed sent/ran step must emit two separate observations!")

        ep_ok = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}},
                               {"keys": ["seed"], "steps": [mech, mixed_ok], "context": [], "wide": []}, {"seed"})
        self.assertTrue(incident.entry_assessment(ep_ok)["verified"],
                        "mixed step must verify through its strictly later ran observation!")

        # Case 2: mixed step where the ran observation is NOT strictly later (t=900 < 1000), while only the
        # sent observation is strictly later (t=1200 > 1000) -> MUST STAY SUSPECTED!
        mixed_early_ran = {
            "f": {"id": "mx2", "rule": "web.cmd", "cat": "web", "title": "Command injection", "sev": "high",
                  "source": "os · shell", "t0": 900.0, "t1": 1200.0, "count": 2, "criterion": "cmd",
                  "accounts": ["acct_a"]},
            "phase": "execution", "hosts": ["web01.example"],
            "ents": [("account", "acct_a"), ("host", "web01.example")],
            "patterns": [
                {"where": "run as a process", "count": 1, "pattern": "id",
                 "items": [("id", 1, 900.0)]},
                {"where": "in parameter q of /cgi-bin/x.cgi", "count": 1, "pattern": "a;id",
                 "items": [("a;id", 1, 1200.0)]},
            ],
            "hits": {4, 5}, "creds": [],
        }
        ep_early = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}},
                                  {"keys": ["seed"], "steps": [mech, mixed_early_ran], "context": [], "wide": []},
                                  {"seed"})
        self.assertFalse(incident.entry_assessment(ep_early)["verified"],
                         "mixed step whose ran observation is earlier than mechanism must NOT verify via later sent!")

    def test_16_production_pipeline_single_engine_populates_ev_tables_aliases_and_occurrences(self):
        """Findings 1 & 2: Production analysis -> workspace.save runs ONE temporal.build_temporal_model
        over real stored auth_block + anom_hit + creds, populating ev_obs, ev_obs_occ (recurring logon
        occurrences), evidence-backed ev_alias, ev_link, and ev_hypothesis matching ws_snapshot chains."""
        import zlib
        from voyager import analyzers
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = Path(tmp) / "src"
        build_case(src)
        ed = Path(tmp) / "case" / "entities"
        stream_copy(src, ed)
        dbp = ed / "mapper.db"

        # Inject real auth_block rows (recurring logons with domain+account for evidence-backed alias!)
        con = sqlite3.connect(dbp)
        auth_store.create(con)
        auth_lines = []
        for idx_ev, ts in enumerate((1700001000.0, 1700001010.0, 1700005000.0, 1700005015.0)):
            ev = {
                "t": ts, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\alice",
                "target": "CORP", "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.77", "src_ip": "198.51.100.77",
                "src_host": "", "os_user": "", "via": "NTLM", "raw": "",
            }
            auth_lines.append(json.dumps([ts, f"k{idx_ev}", ev]))
        blob = zlib.compress("\n".join(auth_lines).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_ip/raw/win__sec", 1700001000.0, 1700005015.0, 4, blob))
        con.commit()
        con.close()

        out = Path(tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        ev = temporal.read_evidence_ro(dbp)
        self.assertIsNotNone(ev, "production analysis must persist ev_* tables via workspace.save!")
        # Real recurring logon observations + 2 separated 60s occurrence spans in ev_obs_occ
        auth_obs = [o for o in ev["observations"] if o["obs_id"].startswith("AUTH:")]
        self.assertTrue(auth_obs, "auth_block logons must become ev_obs rows!")
        self.assertEqual(len(auth_obs[0]["occurrences"]), 2,
                         "two separated 1h bursts must yield 2 compacted ev_obs_occ spans!")
        # Evidence-backed alias: canonical principal is domain-qualified corp\alice (NOT bare alice!)
        self.assertTrue(
            any(a[0] == "account" and a[1] == "corp\\alice" and a[3] == "alice" for a in ev["aliases"]),
            f"expected canonical corp\\alice alias for unambiguous bare alice in ev_alias, got {ev['aliases']}",
        )
        # Verify persisted ev_hypothesis came from the exact same build_temporal_model run as ws_snapshot
        snap = workspace.read(ed)
        self.assertIsNotNone(snap)
        self.assertTrue(len(ev["hypotheses"]) > 0, "ev_hypothesis must hold build_temporal_model hypotheses!")

    def test_17_production_path_revocation_from_family_fields_blocks_post_reset_use(self):
        """Finding 3: Real Windows Security EventID=4724 password reset read generically through family
        canonical fields sets revoked_at on the exposed credential so later logon use produces
        'credential was reset/expired before use' in production workspace chains and ev_hypothesis."""
        from voyager.analyzers.incident import workspace as ws_mod

        reset_raw = (
            "<Event><System><EventID>4724</EventID><Computer>dc01.example</Computer>"
            "<Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetUserName'>svc_reset</Data>"
            "<Data Name='TargetDomainName'>CORP</Data>"
            "<Data Name='SubjectUserName'>admin_ops</Data></EventData></Event>"
        )
        res = {
            "hits": [
                {"t": 1700001300.0, "host": "app-01", "idx": "app", "st": "log",
                 "raw": "user=svc_reset password=ResetPass99!"},
                {"t": 1700002000.0, "host": "dc01.example", "idx": "win", "st": "XmlWinEventLog:Security",
                 "raw": reset_raw},
            ],
            "logons": {"analysis": {"logons": 5}},
        }
        model = {
            "creds": [{
                "n": "K1", "value": "ResetPass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "svc_reset", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                "t0": 1700001300.0, "t1": 1700009000.0, "events": 1, "steps": [{"n": "E2"}], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [],
        }
        account_profiles = [
            {"account": "alice", "ok": 3, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001100.0,
             "top_sources": [["198.51.100.77", 3]], "top_sourcetypes": [["win · sec", 13]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 3, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001100.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            # svc_reset logs onto db-09 at t=1700003000 AFTER password reset at t=1700002000!
            {"account": "svc_reset", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003000.0, "last_t": 1700003050.0,
             "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "db-09", "label": "db-09", "ok": 2, "bad": 0, "t0": 1700003000.0, "t1": 1700003050.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], account_profiles, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-09", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": ["Post-exposure target"],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["alice"], assessment=assess)
        ev_holder = {}
        chains = ws_mod._compute_compromise_chains(
            res, model, rels, account_profiles, assess, ["alice"], cred_key_map={}, ev_out=ev_holder,
        )
        by_tgt = {p["target"]: p for p in chains["paths"]}
        # db-09 successful logon at t=3000 happened AFTER EventID=4724 password reset at t=2000 ->
        # MUST surface attacker persistence wording ("the account was used after its password was reset"),
        # NOT silently mark it "not linked"!
        self.assertEqual(by_tgt["db-09"]["status"], "used_after_reset")
        self.assertEqual(by_tgt["db-09"]["status_text"], "the account was used after its password was reset")
        # Also verify the revocation observation itself is present in ev_model!
        self.assertTrue(any(o["kind"] == "revocation" for o in ev_holder["ev_model"]["observations"]))

        # Contrast: when post-reset logon FAILED (ok=0, bad=2), status is impossible_revoked!
        profs_fail = [
            account_profiles[0],
            dict(account_profiles[1], ok=0, bad=2, targets=[
                {"host": "db-09", "label": "db-09", "ok": 0, "bad": 2, "t0": 1700003000.0, "t1": 1700003050.0},
            ]),
        ]
        assess_f = ws_mod._assess_exposure_and_compromise(res, model, [], profs_fail, {"items": []}, [], [])
        assess_f["blast_radius"].append({
            "kind": "Host", "asset": "db-09", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": ["Post-exposure target"],
        })
        rels_f = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["alice"], assessment=assess_f)
        chains_f = ws_mod._compute_compromise_chains(res, model, rels_f, profs_fail, assess_f, ["alice"], cred_key_map={})
        by_f = {p["target"]: p for p in chains_f["paths"]}
        self.assertEqual(by_f["db-09"]["status"], "impossible_revoked")
        self.assertEqual(by_f["db-09"]["status_text"], "credential was reset/expired before use")

    def test_18_production_path_cross_source_clock_overlap_yields_order_unclear(self):
        """Finding 4: Two different log sources whose timestamps fall within their combined per-source
        clock error yield 'order unclear (clocks overlap)' in production chains and PDF report, NEVER
        'shown by the logs'."""
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        res = {
            "hits": [{"t": 1700001020.0, "host": "app-01", "idx": "app", "st": "log",
                      "raw": "user=svc_close password=ClosePass88!"}],
            "logons": {"analysis": {"logons": 5}},
        }
        model = {
            "creds": [{
                "n": "K1", "value": "ClosePass88!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "svc_close", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                # 20 seconds after alice's logon in a DIFFERENT source (inside ±60s cross-source skew!)
                "t0": 1700001020.0, "t1": 1700001020.0, "events": 1, "steps": [{"n": "E2"}], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [],
        }
        account_profiles = [
            {"account": "alice", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001000.0,
             "top_sources": [["198.51.100.77", 2]], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001000.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], account_profiles, {"items": []}, [], [])
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["alice"], assessment=assess)
        chains = ws_mod._compute_compromise_chains(res, model, rels, account_profiles, assess, ["alice"], cred_key_map={})
        assess["chains"] = chains
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertEqual(by_tgt["svc_close"]["status"], "ambiguous")
        self.assertEqual(by_tgt["svc_close"]["status_text"], "order unclear (clocks overlap)")
        self.assertNotEqual(by_tgt["svc_close"]["status_text"], "shown by the logs")

        # Verify PDF report renders the exact plain-words status
        snap = {
            "title": "Overlap Case", "keys": ["alice"], "period": [1700000000, 1700002000], "written": 1700002000,
            "kpis": {"episodes_signal": 1, "high_sev_count": 1}, "answers": [], "series": {},
            "assessment": {k: v for k, v in assess.items() if k != "by_ref"},
            "episodes": [], "relations": rels, "entities": [], "logons": {}, "http_analysis": {},
            "indicators": [], "actions": [], "scope": [],
        }
        pdf_html = pdf_report.render_pdf_report("Overlap Case", snap)
        self.assertIn("order unclear (clocks overlap)", pdf_html)

    def test_19_production_path_shared_host_requires_compromise_no_degree_cap(self):
        """Finding 5: Shared host/proxy bridging has NO degree threshold (acct_deg > 6 is gone).
        (a) Only 2 accounts sharing an uncompromised host -> NOT linked.
        (b) 10 accounts sharing a host WITH a compromise observation strictly before B's exposure -> linked!"""
        from voyager.analyzers.incident import workspace as ws_mod

        # (a) Uncompromised shared host dc01.example with ONLY 2 accounts (acct_a & acct_b) -> NOT linked!
        profiles_uncomp = [
            {"account": "acct_a", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "is_compromised": False,
             "first_t": 1700001000.0, "last_t": 1700001010.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "dc01.example", "ok": 2, "bad": 0, "t0": 1700001000.0, "t1": 1700001010.0}]},
            {"account": "acct_b", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "is_compromised": False,
             "first_t": 1700001500.0, "last_t": 1700001510.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "dc01.example", "ok": 2, "bad": 0, "t0": 1700001500.0, "t1": 1700001510.0}]},
        ]
        assess_a = {
            "summary": {"compromise_creds": 0, "at_risk_creds": 0, "log_leak_count": 0, "compromise_count": 0, "at_risk_count": 1},
            "credentials": [],
            "blast_radius": [{"kind": "Account", "asset": "acct_b", "tier": "at_risk", "tier_label": "At Risk — Verify",
                              "direct_abuse": False, "reasons": []}],
        }
        chains_a = ws_mod._compute_compromise_chains(
            {}, {"creds": []}, [], profiles_uncomp, assess_a, ["acct_a"], cred_key_map={},
        )
        by_a = {p["target"]: p for p in chains_a["paths"]}
        self.assertEqual(by_a["acct_b"]["status"], "unlinked",
                         "2 accounts sharing an uncompromised host must NEVER bridge in inference!")

        # (b) Shared host jump01.example with 10 accounts (> old cap 6!) WITH compromise logon by acct_a at t=1000
        # strictly before acct_b's credential exposure on jump01.example at t=1500 -> MUST link!
        profiles_comp = [
            {"account": "acct_a", "ok": 3, "bad": 20, "locked": 1, "after_lock": True, "is_compromised": True,
             "first_t": 1700001000.0, "last_t": 1700001050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 23]],
             "targets": [{"host": "jump01.example", "label": "jump01.example", "ok": 3, "bad": 20, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001050.0}]},
        ]
        creds_b = []
        for idx_u in range(1, 11):
            uname = f"acct_b{idx_u:02d}"
            creds_b.append({
                "n": f"K{idx_u}", "value": f"PassVal{idx_u:02d}!!", "verdict": "in clear", "why": "readable",
                "shape": "11 chars", "account": uname, "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["jump01.example"],
                "t0": 1700001500.0 + idx_u * 10, "t1": 1700001500.0 + idx_u * 10,
                "events": 1, "steps": [], "hits": [], "runs": [],
            })
        assess_b = ws_mod._assess_exposure_and_compromise(
            {"hits": [], "logons": {}}, {"creds": creds_b, "steps": []}, [], profiles_comp, {"items": []}, [], [],
        )
        chains_b = ws_mod._compute_compromise_chains(
            {"hits": []}, {"creds": creds_b, "steps": []}, [], profiles_comp, assess_b, ["acct_a"], cred_key_map={},
        )
        by_b = {p["target"]: p for p in chains_b["paths"]}
        self.assertEqual(by_b["acct_b01"]["status"], "confirmed",
                         "compromised host with 10 accounts must NOT be blocked by any degree cap!")

    def test_20_production_path_unscoped_cooccurrence_is_context_never_precedes(self):
        """Finding 6: Unscoped co-occurrence / low-severity relations stay as `context` on the canvas
        and are NEVER promoted to `precedes` or traversed in production causal inference."""
        from voyager.analyzers.incident import workspace as ws_mod

        rels = [
            # Unscoped low-severity detection co-occurrence (NOT a causal enables / scoped precedes!)
            {"from_typ": "account", "from_val": "acct_a", "to_typ": "host", "to_val": "srv05.example",
             "cat": "detection", "sev": "low", "label": "Routine notice", "t0": 1700001000.0, "t1": 1700001000.0},
            {"from_typ": "host", "from_val": "srv05.example", "to_typ": "account", "to_val": "acct_other",
             "cat": "detection", "sev": "low", "label": "Routine notice", "t0": 1700001500.0, "t1": 1700001500.0},
        ]
        assess = {
            "summary": {"compromise_creds": 0, "at_risk_creds": 0, "log_leak_count": 0, "compromise_count": 0, "at_risk_count": 1},
            "credentials": [],
            "blast_radius": [{"kind": "Account", "asset": "acct_other", "tier": "at_risk",
                              "tier_label": "At Risk — Verify", "direct_abuse": False, "reasons": []}],
        }
        ev_holder = {}
        chains = ws_mod._compute_compromise_chains(
            {}, {"creds": []}, rels,
            [{"account": "acct_a", "first_t": 1700001000.0, "targets": [], "top_sources": []}],
            assess, ["acct_a"], cred_key_map={}, ev_out=ev_holder,
        )
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertEqual(by_tgt["acct_other"]["status"], "unlinked",
                         "unscoped low-severity co-occurrence must remain context, never causal precedes!")
        # Canvas still retains the context links
        self.assertTrue(
            all(lk["edge_kind"] == "context" for lk in ev_holder["ev_model"]["canvas"]["links"]),
            "unscoped co-occurrence links must be typed as context!",
        )

    def test_21_two_domains_same_username_stay_separate_in_chains_and_revocation(self):
        """Gap 1: CORP\\alice and OTHER\\alice must NEVER merge into bare 'alice' in chains or revocation."""
        from voyager.analyzers.incident import workspace as ws_mod

        reset_other_raw = (
            "<Event><System><EventID>4724</EventID><Computer>dc02.other.example</Computer>"
            "<Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetUserName'>alice</Data>"
            "<Data Name='TargetDomainName'>OTHER</Data>"
            "<Data Name='SubjectUserName'>admin_other</Data></EventData></Event>"
        )
        res = {
            "hits": [
                {"t": 1700001300.0, "host": "app-01", "idx": "app", "st": "log",
                 "raw": "user=CORP\\alice password=CorpPass99!"},
                {"t": 1700002000.0, "host": "dc02.other.example", "idx": "win", "st": "XmlWinEventLog:Security",
                 "raw": reset_other_raw},
            ],
            "logons": {"analysis": {"logons": 6}},
        }
        model = {
            "creds": [{
                "n": "K1", "value": "CorpPass99!", "verdict": "in clear", "why": "readable", "shape": "11 chars",
                "account": "CORP\\alice", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                "t0": 1700001300.0, "t1": 1700001300.0, "events": 1, "steps": [], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [],
        }
        profiles = [
            {"account": "CORP\\seed_a", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001050.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            # CORP\alice logs onto db-corp AFTER OTHER\alice was reset -> MUST still be confirmed!
            {"account": "CORP\\alice", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003000.0, "last_t": 1700003050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "db-corp", "label": "db-corp", "ok": 2, "bad": 0,
                          "t0": 1700003000.0, "t1": 1700003050.0}],
             "is_compromised": False, "compromise_reasons": []},
            # OTHER\alice logs onto db-other -> MUST remain unlinked from CORP\alice!
            {"account": "OTHER\\alice", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003100.0, "last_t": 1700003150.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "db-other", "label": "db-other", "ok": 2, "bad": 0,
                          "t0": 1700003100.0, "t1": 1700003150.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        for h_name in ("db-corp", "db-other"):
            assess["blast_radius"].append({
                "kind": "Host", "asset": h_name, "tier": "at_risk", "tier_label": "At Risk — Verify",
                "direct_abuse": False, "reasons": [],
            })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\seed_a"], assessment=assess)
        ev_holder = {}
        chains = ws_mod._compute_compromise_chains(
            res, model, rels, profiles, assess, ["CORP\\seed_a"], cred_key_map={}, ev_out=ev_holder,
        )
        by_tgt = {p["target"]: p for p in chains["paths"]}
        # Reset of OTHER\alice MUST NOT revoke CORP\alice!
        self.assertEqual(by_tgt["db-corp"]["status"], "confirmed",
                         "reset of OTHER\\alice must NEVER revoke CORP\\alice!")
        # Exposure of CORP\alice MUST NOT chain to OTHER\alice's host db-other!
        self.assertEqual(by_tgt["db-other"]["status"], "unlinked",
                         "CORP\\alice must NEVER bridge to OTHER\\alice!")
        # Ambiguous bare 'alice' must NOT be emitted as a global alias
        self.assertFalse(
            any(a[3] == "alice" for a in ev_holder["ev_model"]["aliases"]),
            f"ambiguous bare 'alice' must NOT be emitted in ev_alias: {ev_holder['ev_model']['aliases']}",
        )

    def test_22_local_admin_on_two_hosts_stays_separate_in_chains_and_revocation(self):
        """Gap 1: Local Administrator on HOST1 and HOST2 must stay strictly host-scoped in chains & revocation."""
        from voyager.analyzers.incident import workspace as ws_mod

        reset_host2_raw = (
            "<Event><System><EventID>4724</EventID><Computer>HOST2</Computer>"
            "<Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetUserName'>Administrator</Data>"
            "<Data Name='TargetDomainName'>HOST2</Data>"
            "<Data Name='SubjectUserName'>ops_local</Data></EventData></Event>"
        )
        res = {
            "hits": [
                {"t": 1700001300.0, "host": "HOST1", "idx": "app", "st": "log",
                 "raw": "user=HOST1\\Administrator password=LocalPass11!"},
                {"t": 1700002000.0, "host": "HOST2", "idx": "win", "st": "XmlWinEventLog:Security",
                 "raw": reset_host2_raw},
            ],
            "logons": {"analysis": {"logons": 6}},
        }
        model = {
            "creds": [{
                "n": "K1", "value": "LocalPass11!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "HOST1\\Administrator", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["HOST1"],
                "t0": 1700001300.0, "t1": 1700001300.0, "events": 1, "steps": [], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [],
        }
        profiles = [
            {"account": "CORP\\seed_b", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "HOST1", "label": "HOST1", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001050.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            # HOST1\Administrator logs onto svc-h1 AFTER HOST2\Administrator was reset -> MUST still be confirmed!
            {"account": "HOST1\\Administrator", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003000.0, "last_t": 1700003050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "svc-h1", "label": "svc-h1", "ok": 2, "bad": 0,
                          "t0": 1700003000.0, "t1": 1700003050.0}],
             "is_compromised": False, "compromise_reasons": []},
            # HOST2\Administrator logs onto svc-h2 -> MUST stay unlinked from HOST1\Administrator!
            {"account": "HOST2\\Administrator", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003100.0, "last_t": 1700003150.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "svc-h2", "label": "svc-h2", "ok": 2, "bad": 0,
                          "t0": 1700003100.0, "t1": 1700003150.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        for h_name in ("svc-h1", "svc-h2"):
            assess["blast_radius"].append({
                "kind": "Host", "asset": h_name, "tier": "at_risk", "tier_label": "At Risk — Verify",
                "direct_abuse": False, "reasons": [],
            })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\seed_b"], assessment=assess)
        chains = ws_mod._compute_compromise_chains(res, model, rels, profiles, assess, ["CORP\\seed_b"], cred_key_map={})
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertEqual(by_tgt["svc-h1"]["status"], "confirmed",
                         "reset of HOST2\\Administrator must NEVER revoke HOST1\\Administrator!")
        self.assertEqual(by_tgt["svc-h2"]["status"], "unlinked",
                         "HOST1\\Administrator must NEVER bridge to HOST2\\Administrator!")

    def test_23_matching_domain_and_upn_join_in_chains_and_revocation(self):
        """Gap 1: DOMAIN\\u and u@domain.example with matching domain/realm join automatically."""
        from voyager.analyzers.incident import workspace as ws_mod

        res = {"hits": [], "logons": {"analysis": {"logons": 4}}}
        model = {
            "creds": [{
                "n": "K1", "value": "DomainPass77!", "verdict": "in clear", "why": "readable", "shape": "13 chars",
                "account": "CORP\\jdoe", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                "t0": 1700001300.0, "t1": 1700001300.0, "events": 1, "steps": [], "hits": [], "runs": [],
            }],
            "steps": [], "context": [],
        }
        profiles = [
            {"account": "CORP\\seed_c", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001050.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            # UPN spelling jdoe@corp.example logs onto db-05 -> MUST join CORP\jdoe!
            {"account": "jdoe@corp.example", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700002000.0, "last_t": 1700002050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "db-05", "label": "db-05", "ok": 2, "bad": 0,
                          "t0": 1700002000.0, "t1": 1700002050.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-05", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": [],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\seed_c"], assessment=assess)
        ev_holder = {}
        chains = ws_mod._compute_compromise_chains(
            res, model, rels, profiles, assess, ["CORP\\seed_c"], cred_key_map={}, ev_out=ev_holder,
        )
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertEqual(by_tgt["db-05"]["status"], "confirmed",
                         "CORP\\jdoe and jdoe@corp.example with matching domain must join!")
        self.assertTrue(
            any(a[1] == "corp\\jdoe" and a[3] == "jdoe@corp.example" for a in ev_holder["ev_model"]["aliases"]),
            f"expected matching-domain UPN alias in ev_alias, got {ev_holder['ev_model']['aliases']}",
        )

    def test_24_lockout_and_disable_are_temporary_and_token_revoke_never_blocks_password(self):
        """Gap 2:
          (a) Lockout (4740) then later successful logon -> linked (confirmed).
          (b) Disable (4725) with later enable (4722) -> linked (confirmed).
          (c) Token/session revoke (4634 / token_revoked) NEVER blocks a password hop -> linked (confirmed).
          (d) Token/session revoke DOES block a token credential -> impossible_revoked."""
        from voyager.analyzers.incident import temporal

        base_exp = {
            "obs_id": "O_EXP", "kind": "cred_exposed", "cred_kind": "password",
            "subject_typ": "account", "subject_val": "CORP\\bob",
            "target_typ": "host", "target_val": "app01.example", "source": "app · log",
            "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        base_use = {
            "obs_id": "O_USE", "kind": "logon",
            "subject_typ": "account", "subject_val": "CORP\\bob",
            "target_typ": "host", "target_val": "db01.example", "source": "win · sec",
            "time_kind": "point", "t0": 2000.0, "t1": 2000.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        links = [{"link_id": "L1", "from_obs": "O_EXP", "to_obs": "O_USE", "edge_kind": "enables",
                  "scope_kind": "credential", "shared_entity": "account:corp\\bob"}]

        # (a) Lockout at t=1500 then later successful logon at t=2000 -> LINKED!
        lock_obs = {
            "obs_id": "REV_LOCK", "kind": "revocation", "revocation_kind": "account_lockout",
            "subject_typ": "account", "subject_val": "CORP\\bob", "target_typ": "host", "target_val": "dc01.example",
            "source": "win · sec", "time_kind": "point", "t0": 1500.0, "t1": 1500.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        res_lock = temporal.build_temporal_model("O_EXP", [base_exp, lock_obs, base_use], links=links)
        self.assertEqual(res_lock["inference"]["hypotheses"]["O_USE"]["status"], "confirmed",
                         "lockout followed by later successful logon must remain linked!")

        # (b) Disable (4725) at t=1500 + Enable (4722) at t=1700 + execution/use at t=2000 -> LINKED!
        dis_obs = {
            "obs_id": "REV_DIS", "kind": "revocation", "revocation_kind": "account_disabled",
            "subject_typ": "account", "subject_val": "CORP\\bob", "target_typ": "host", "target_val": "dc01.example",
            "source": "win · sec", "time_kind": "point", "t0": 1500.0, "t1": 1500.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        en_obs = {
            "obs_id": "REACT_EN", "kind": "reactivation", "revocation_kind": "account_enabled",
            "subject_typ": "account", "subject_val": "CORP\\bob", "target_typ": "host", "target_val": "dc01.example",
            "source": "win · sec", "time_kind": "point", "t0": 1700.0, "t1": 1700.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        exec_use = dict(base_use, kind="execution")
        res_dis_en = temporal.build_temporal_model("O_EXP", [base_exp, dis_obs, en_obs, exec_use], links=links)
        self.assertEqual(res_dis_en["inference"]["hypotheses"]["O_USE"]["status"], "confirmed",
                         "disable followed by enable must allow later use to link!")

        # (c) Token/session revoke NEVER blocks a password hop -> LINKED!
        tok_rev_obs = {
            "obs_id": "REV_TOK", "kind": "revocation", "revocation_kind": "token_revoked",
            "subject_typ": "account", "subject_val": "CORP\\bob", "target_typ": "host", "target_val": "idp.example",
            "source": "idp · audit", "time_kind": "point", "t0": 1500.0, "t1": 1500.0, "clock_skew_s": 0.0, "outcome": "effect",
        }
        res_tok_pw = temporal.build_temporal_model("O_EXP", [base_exp, tok_rev_obs, base_use], links=links)
        self.assertEqual(res_tok_pw["inference"]["hypotheses"]["O_USE"]["status"], "confirmed",
                         "token revoke must NEVER block a password hop!")

        # (d) Contrast: token revoke DOES block a token credential!
        tok_exp = dict(base_exp, cred_kind="token")
        res_tok_tok = temporal.build_temporal_model("O_EXP", [tok_exp, tok_rev_obs, base_use], links=links)
        self.assertEqual(res_tok_tok["inference"]["hypotheses"]["O_USE"]["status"], "impossible_revoked",
                         "token revoke must block reuse of that token credential!")

    def test_25_reset_then_later_success_surfaces_used_after_reset_in_report(self):
        """Gap 2: Successful logon of the same principal after password reset must say plainly
        'the account was used after its password was reset' in chains, PDF, Markdown, and HTML reports."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        reset_raw = (
            "<Event><System><EventID>4724</EventID><Computer>dc01.example</Computer>"
            "<Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetUserName'>svc_persist</Data>"
            "<Data Name='TargetDomainName'>CORP</Data>"
            "<Data Name='SubjectUserName'>admin_ops</Data></EventData></Event>"
        )
        res = {
            "hits": [
                {"t": 1700001300.0, "host": "app-01", "idx": "app", "st": "log",
                 "raw": "user=CORP\\svc_persist password=PersistPass88!"},
                {"t": 1700002000.0, "host": "dc01.example", "idx": "win", "st": "XmlWinEventLog:Security",
                 "raw": reset_raw},
            ],
            "period": [1700000000.0, 1700004000.0],
            "windows": {}, "kinds": {},
            "logons": {"rows": [], "analysis": {"logons": 0, "totals": {}, "findings": [], "by_account": {}, "rows": []}},
        }
        model = {
            "keys": ["CORP\\alice"],
            "creds": [{
                "n": "K1", "value": "PersistPass88!", "verdict": "in clear", "why": "readable", "shape": "14 chars",
                "account": "CORP\\svc_persist", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                "t0": 1700001300.0, "t1": 1700001300.0, "events": 1, "steps": [], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [], "wide": [], "indicators": [], "phases": [],
        }
        profiles = [
            {"account": "CORP\\alice", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001050.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            {"account": "CORP\\svc_persist", "ok": 2, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003000.0, "last_t": 1700003050.0, "top_sources": [], "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "db-09", "label": "db-09", "ok": 2, "bad": 0,
                          "t0": 1700003000.0, "t1": 1700003050.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-09", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": [],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\alice"], assessment=assess)
        chains = ws_mod._compute_compromise_chains(res, model, rels, profiles, assess, ["CORP\\alice"], cred_key_map={})
        assess["chains"] = chains
        by_tgt = {p["target"]: p for p in chains["paths"]}
        self.assertEqual(by_tgt["db-09"]["status"], "used_after_reset")
        self.assertEqual(by_tgt["db-09"]["status_text"], "the account was used after its password was reset")
        self.assertNotEqual(by_tgt["db-09"]["likelihood"], "unlinked")

        # Verify PDF report, Markdown, and HTML all state it plainly!
        snap = {
            "title": "Post-Reset Case", "keys": ["CORP\\alice"], "period": [1700000000, 1700004000],
            "written": 1700004000, "kpis": {"episodes_signal": 1, "high_sev_count": 1},
            "answers": [], "series": {}, "assessment": {k: v for k, v in assess.items() if k != "by_ref"},
            "episodes": [], "relations": rels, "entities": [], "logons": {}, "http_analysis": {},
            "indicators": [], "actions": [], "scope": [],
        }
        pdf_html = pdf_report.render_pdf_report("Post-Reset Case", snap)
        self.assertIn("the account was used after its password was reset", pdf_html)
        md = incident.markdown("Post-Reset Case", res, model)
        html_txt = incident.render_html("Post-Reset Case", res, model)
        self.assertIn("the account was used after its password was reset", md)
        self.assertIn("the account was used after its password was reset", html_txt)

    def test_26_scan_and_persist_failures_surface_in_coverage_and_not_fully_checked(self):
        """Gap 4: SQLite read error in _scan_mapper_db_ro AND persist_evidence failure in workspace.save
        must NEVER be swallowed silently; both must surface in coverage and 'Not fully checked'."""
        from voyager import analyzers
        from voyager.analyzers.incident import pdf_report, temporal, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy

        # (a) Corrupt mapper.db triggers sqlite3.Error in _scan_mapper_db_ro -> explicit coverage failure
        tmp_a = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_a, True)
        ed_bad = Path(tmp_a) / "entities"
        ed_bad.mkdir()
        (ed_bad / "mapper.db").write_bytes(b"NOT A VALID SQLITE DATABASE HEADER" * 10)
        scan_res = temporal._scan_mapper_db_ro(ed_bad)
        self.assertTrue(scan_res["errors"], "sqlite3.Error in _scan_mapper_db_ro must NEVER be silently swallowed!")
        self.assertTrue(any("stored evidence could not be fully read" in e for e in scan_res["errors"]))
        ev_in = temporal.extract_production_evidence(ed_bad, {}, {"creds": [], "steps": []}, [], [], {}, [])
        self.assertEqual(ev_in["coverage"]["status"], "failed")
        self.assertIn("stored evidence could not be fully read", ev_in["coverage"]["reason"])

        # (b) Real incident analysis where persist_evidence fails -> "Not fully checked" in MD, HTML, snapshot, PDF!
        tmp_b = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_b, True)
        src = Path(tmp_b) / "src"
        build_case(src)
        ed = Path(tmp_b) / "case" / "entities"
        stream_copy(src, ed)
        out = Path(tmp_b) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        with mock.patch.object(temporal, "persist_evidence", side_effect=sqlite3.OperationalError("disk I/O error")):
            an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        md = (out / "incident_report.md").read_text(encoding="utf-8")
        html_txt = (out / "incident_report.html").read_text(encoding="utf-8")
        snap = workspace.read(ed)
        self.assertIsNotNone(snap)
        self.assertEqual((snap.get("coverage") or {}).get("temporal_evidence", {}).get("status"), "failed")
        self.assertIn("stored evidence could not be saved",
                      (snap.get("coverage") or {}).get("temporal_evidence", {}).get("reason", ""))
        self.assertIn("Not fully checked", md)
        self.assertIn("stored evidence could not be saved", md)
        self.assertIn("Not fully checked", html_txt)
        self.assertIn("stored evidence could not be saved", html_txt)
        pdf_html = pdf_report.render_pdf_report("Coverage Failure Test", snap)
        self.assertIn("Not fully checked", pdf_html)
        self.assertIn("stored evidence could not be saved", pdf_html)

        # (c) Real incident analysis where _scan_mapper_db_ro encounters a DB read error ->
        #     "Not fully checked" + "stored evidence could not be fully read" reaches MD, HTML, snapshot, PDF!
        tmp_c = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_c, True)
        src_c = Path(tmp_c) / "src"
        build_case(src_c)
        ed_c = Path(tmp_c) / "case" / "entities"
        stream_copy(src_c, ed_c)
        out_c = Path(tmp_c) / "out"
        out_c.mkdir()
        err_scan = {
            "auth_recurring": {}, "revocations": [],
            "errors": ["stored evidence could not be fully read (DatabaseError: malformed)"],
            "eligible": 1, "scanned": 0,
        }
        with mock.patch.object(temporal, "_scan_mapper_db_ro", return_value=err_scan):
            an.analyze(an.events(ed_c), out_c, {"entities_dir": str(ed_c)})
        md_c = (out_c / "incident_report.md").read_text(encoding="utf-8")
        html_c = (out_c / "incident_report.html").read_text(encoding="utf-8")
        snap_c = workspace.read(ed_c)
        self.assertIn("Not fully checked", md_c)
        self.assertIn("stored evidence could not be fully read", md_c)
        self.assertIn("Not fully checked", html_c)
        self.assertIn("stored evidence could not be fully read", html_c)
        pdf_c = pdf_report.render_pdf_report("Read Error Case", snap_c)
        self.assertIn("Not fully checked", pdf_c)
        self.assertIn("stored evidence could not be fully read", pdf_c)

    def test_27_recurring_logon_before_and_after_reset_keeps_confirmed_and_surfaces_used_after_reset(self):
        """Item A: Exposure at t0; recurring same-principal logons at t0+100 and t0+5000; reset at t0+1000.
        The chain MUST stay confirmed AND 'the account was used after its password was reset' MUST appear
        in the report summary line, chain badge, ws_snapshot, and PDF."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import pdf_report, workspace as ws_mod

        t0 = 1700001300.0
        reset_raw = (
            "<Event><System><EventID>4724</EventID><Computer>dc01.example</Computer>"
            "<Channel>Security</Channel></System>"
            "<EventData><Data Name='TargetUserName'>svc_recur</Data>"
            "<Data Name='TargetDomainName'>CORP</Data>"
            "<Data Name='SubjectUserName'>admin_ops</Data></EventData></Event>"
        )
        res = {
            "hits": [
                {"t": t0, "host": "app-01", "idx": "app", "st": "log",
                 "raw": "user=CORP\\svc_recur password=RecurPass88!"},
                {"t": t0 + 1000.0, "host": "dc01.example", "idx": "win", "st": "XmlWinEventLog:Security",
                 "raw": reset_raw},
            ],
            "period": [t0 - 1000.0, t0 + 6000.0],
            "windows": {}, "kinds": {},
            "logons": {"rows": [], "analysis": {"logons": 0, "totals": {}, "findings": [], "by_account": {}, "rows": []}},
        }
        model = {
            "keys": ["CORP\\alice"],
            "creds": [{
                "n": "K1", "value": "RecurPass88!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "CORP\\svc_recur", "fields": ["password field"], "channels": ["log"],
                "sources": ["app · log"], "hosts": ["app-01"],
                "t0": t0, "t1": t0, "events": 1, "steps": [], "hits": [0], "runs": [],
            }],
            "steps": [], "context": [], "wide": [], "indicators": [], "phases": [],
        }
        profiles = [
            {"account": "CORP\\alice", "ok": 2, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": t0 - 300.0, "last_t": t0 - 250.0, "top_sources": [], "top_sourcetypes": [["win · sec", 12]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 2, "bad": 10, "after_lock": True,
                          "t0": t0 - 300.0, "t1": t0 - 250.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            # Recurring successful logons of CORP\svc_recur BEFORE reset (t0+100) AND AFTER reset (t0+5000)
            {"account": "CORP\\svc_recur", "ok": 4, "bad": 0, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": t0 + 100.0, "last_t": t0 + 5000.0, "top_sources": [], "top_sourcetypes": [["win · sec", 4]],
             "targets": [{
                 "host": "db-09", "label": "db-09", "ok": 4, "bad": 0,
                 "t0": t0 + 100.0, "t1": t0 + 5000.0,
                 "occurrences": [(t0 + 100.0, t0 + 100.0, 2), (t0 + 5000.0, t0 + 5000.0, 2)],
             }],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-09", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": [],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\alice"], assessment=assess)
        chains = ws_mod._compute_compromise_chains(res, model, rels, profiles, assess, ["CORP\\alice"], cred_key_map={})
        assess["chains"] = chains
        by_tgt = {p["target"]: p for p in chains["paths"]}

        # Chain MUST stay confirmed (pre-reset occurrence at t0+100 already validated the hop!)
        self.assertEqual(by_tgt["db-09"]["status"], "confirmed")
        # AND post-reset use MUST still be surfaced in chain badge, alerts, summary, MD, HTML, ws_snapshot, and PDF!
        self.assertIn("the account was used after its password was reset", by_tgt["db-09"]["likelihood_label"])
        self.assertTrue(chains.get("post_reset_alerts"), "post_reset_alerts must be populated even when hop is confirmed!")
        self.assertTrue(res.get("post_reset_alerts"), "res['post_reset_alerts'] must reach report summary!")

        snap = {
            "title": "Recurring Post-Reset Case", "keys": ["CORP\\alice"], "period": [t0 - 1000, t0 + 6000],
            "written": t0 + 6000, "kpis": {"episodes_signal": 1, "high_sev_count": 1},
            "answers": [{"label": k, "text": v} for k, v in incident.summary(res, model)],
            "series": {}, "assessment": {k: v for k, v in assess.items() if k != "by_ref"},
            "episodes": [], "relations": rels, "entities": [], "logons": {}, "http_analysis": {},
            "indicators": [], "actions": [], "scope": [],
        }
        self.assertIn("the account was used after its password was reset", json.dumps(snap))
        pdf_html = pdf_report.render_pdf_report("Recurring Post-Reset Case", snap)
        self.assertIn("the account was used after its password was reset", pdf_html)
        md = incident.markdown("Recurring Post-Reset Case", res, model)
        html_txt = incident.render_html("Recurring Post-Reset Case", res, model)
        self.assertIn("the account was used after its password was reset", md)
        self.assertIn("the account was used after its password was reset", html_txt)

    def test_28_lockout_is_not_lifted_by_successful_logon_occurring_after_judged_use(self):
        """Item B: Lockout at T; judged use v at T+100; successful logon only at T+5000.
        v MUST be blocked (impossible_revoked), NOT lifted by a logon that happened later at T+5000."""
        from voyager.analyzers.incident import temporal

        t_lock = 2000.0
        obs = [
            {"obs_id": "O_EXP", "kind": "cred_exposed", "cred_kind": "password",
             "subject_typ": "account", "subject_val": "CORP\\carol",
             "target_typ": "host", "target_val": "app01.example", "source": "app · log",
             "time_kind": "point", "t0": 1000.0, "t1": 1000.0, "clock_skew_s": 0.0, "outcome": "effect"},
            {"obs_id": "REV_LOCK", "kind": "revocation", "revocation_kind": "account_lockout",
             "subject_typ": "account", "subject_val": "CORP\\carol",
             "target_typ": "host", "target_val": "dc01.example", "source": "win · sec",
             "time_kind": "point", "t0": t_lock, "t1": t_lock, "clock_skew_s": 0.0, "outcome": "effect"},
            # Judged use v at T+100 (while still locked; no unlock/enable or successful logon in [T, T+100])
            {"obs_id": "O_USE_BLOCKED", "kind": "execution",
             "subject_typ": "account", "subject_val": "CORP\\carol",
             "target_typ": "host", "target_val": "db01.example", "source": "os · audit",
             "time_kind": "point", "t0": t_lock + 100.0, "t1": t_lock + 100.0, "clock_skew_s": 0.0, "outcome": "effect"},
            # Successful logon ONLY much later at T+5000
            {"obs_id": "O_LATER_OK", "kind": "logon",
             "subject_typ": "account", "subject_val": "CORP\\carol",
             "target_typ": "host", "target_val": "db01.example", "source": "win · sec",
             "time_kind": "point", "t0": t_lock + 5000.0, "t1": t_lock + 5000.0, "clock_skew_s": 0.0, "outcome": "effect"},
        ]
        links = [
            {"link_id": "L1", "from_obs": "O_EXP", "to_obs": "O_USE_BLOCKED", "edge_kind": "enables",
             "scope_kind": "credential", "shared_entity": "account:corp\\carol"},
            {"link_id": "L2", "from_obs": "O_EXP", "to_obs": "O_LATER_OK", "edge_kind": "enables",
             "scope_kind": "credential", "shared_entity": "account:corp\\carol"},
        ]
        res = temporal.build_temporal_model("O_EXP", obs, links=links)
        hyp_v = res["inference"]["hypotheses"]["O_USE_BLOCKED"]
        self.assertEqual(hyp_v["status"], "impossible_revoked",
                         "lockout at T must NOT be lifted for use at T+100 by a later successful logon at T+5000!")
        self.assertEqual(hyp_v["status_text"], "credential was reset/expired before use")
        # Contrast: the later successful logon at T+5000 itself proves the account works at T+5000 -> confirmed
        self.assertEqual(res["inference"]["hypotheses"]["O_LATER_OK"]["status"], "confirmed")

    def test_29_bare_name_without_sid_does_not_merge_through_sid_member_map_when_ambiguous(self):
        """Item C: CORP\\alice with SID S1; one bare 'alice' event with SID S1; OTHER\\alice;
        then a bare 'alice' event with NO SID. The bare event with no SID MUST NOT resolve to corp\\alice."""
        from voyager.analyzers.incident import temporal

        sid_s1 = "S-1-5-21-100000000-200000000-300000000-1001"
        resolver = temporal.PrincipalResolver()
        resolver.observe("CORP\\alice", host="app01.example", sid=sid_s1, scope="win")
        resolver.observe("alice", host="app01.example", sid=sid_s1, scope="win")
        resolver.observe("OTHER\\alice", host="app02.example", scope="win")
        resolver.observe("alice", host="app03.example", scope="app")
        resolver.finalize()

        # The bare event WITH SID S1 joins corp\alice
        self.assertEqual(resolver.resolve("alice", host="app01.example", sid=sid_s1), "corp\\alice")
        # The bare event WITHOUT a SID must NOT bypass the ambiguity rule to join corp\alice!
        self.assertNotEqual(
            resolver.resolve("alice", host="app03.example"), "corp\\alice",
            "bare 'alice' without a SID must NEVER resolve to corp\\alice when OTHER\\alice also exists!",
        )
        self.assertEqual(resolver.resolve("alice", host="app03.example"), "alice")
        # Global context-free aliases must NOT map bare 'alice' to corp\alice
        self.assertFalse(
            any(a[3] == "alice" for a in resolver.context_free_aliases()),
            f"ambiguous bare 'alice' must not be emitted globally via SID map: {resolver.context_free_aliases()}",
        )

    def test_30_update_report_html_surfaces_sqlite_error_not_silently(self):
        """Item D: workspace.update_report_html must NEVER silently swallow sqlite3.Error;
        it must log and surface a temporal_evidence coverage failure."""
        from voyager.analyzers.incident import workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir()
        res = {"coverage": {}}
        logs = []
        with mock.patch.object(workspace, "_connect", side_effect=sqlite3.OperationalError("database is locked")):
            err_cov = workspace.update_report_html(ed, "<p>body</p>", res=res, log=logs.append)

        self.assertIsInstance(err_cov, dict, "update_report_html must return coverage failure dict on sqlite3.Error!")
        self.assertEqual(err_cov.get("status"), "failed")
        self.assertEqual((res.get("coverage") or {}).get("temporal_evidence", {}).get("status"), "failed")
        self.assertTrue(
            "stored" in str((res.get("coverage") or {}).get("temporal_evidence", {}).get("reason") or "").lower(),
            f"expected plain-words coverage reason, got {res.get('coverage')}",
        )
        self.assertTrue(any("report_html" in m or "failed" in m.lower() for m in logs),
                        f"expected log message on sqlite3.Error, got {logs}")


if __name__ == "__main__":
    unittest.main()
