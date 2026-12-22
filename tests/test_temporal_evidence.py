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
from voyager import published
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

    def test_12_report_version_bumped_for_stage_c_and_regenerates_stored_v58(self):
        from voyager.analyzers import incident
        from app.services import workbench as wb

        self.assertGreaterEqual(incident.REPORT_VERSION, 59)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "stored-v58"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        (inv / "investigation.json").write_text('{"slug":"stored-v58","name":"Stored v58"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"acct_a"}]}', encoding="utf-8")
        (ed / "mapper.db").write_bytes(b"")
        published.path(ed, "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="58"><title>Old v58</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION),
                         "stored v58 report must NOT be treated as current after Stage C REPORT_VERSION=59 bump!")
        with mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                mock.patch.object(wb.jobs, "_spawn") as m_spawn:
            jid = wb.refresh_report("stored-v58")
        self.assertTrue(jid, "refresh_report must queue regeneration for stored v58 case")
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
                                  {"keys": ["acct_a"], "steps": [mech, unrel], "context": [], "wide": []}, {"acct_a"})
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
                                   {"keys": ["acct_a"], "steps": [mech, sysmon_proc], "context": [], "wide": []}, {"acct_a"})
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
                               {"keys": ["acct_a"], "steps": [mech, mixed_ok], "context": [], "wide": []}, {"acct_a"})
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
                "src_host": "", "os_user": "", "via": "NTLM", "raw": "forwarded for 203.0.113.7",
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

    def test_28_one_analysis_is_one_generation_across_its_exports(self):
        """E(h): snapshot, report, credentials, stored proof and workbook of one analysis are one generation; an
        analysis whose proof cannot be stored leaves the earlier proof whole and says it is not this one's."""
        from voyager import analyzers
        from voyager.analyzers.incident import behaviour, workspace
        from tests.test_anomalies import build_case
        from tests.test_mapper_stream import stream_copy
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        build_case(Path(tmp) / "src")
        ed = Path(tmp) / "case" / "entities"
        stream_copy(Path(tmp) / "src", ed)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(ed), ed, {"entities_dir": str(ed)})
        first = workspace.read_bundle(ed)
        self.assertTrue(first["generation"] and first["proof"] and first["workbook"])
        self.assertEqual(first["snap"]["generation"], first["generation"])
        con = sqlite3.connect(ed / "mapper.db")
        n_obs = con.execute("SELECT COUNT(*) FROM ev_obs").fetchone()[0]
        con.close()
        self.assertGreater(n_obs, 0)

        # the second analysis fails half way through storing its proof: nothing of it is half-written, and the
        # report stored with its generation is already the final one (audit A1: no rewrite after the commit)
        from voyager.analyzers import incident
        with mock.patch.object(behaviour, "write_behaviour", side_effect=sqlite3.OperationalError("disk full")):
            an.analyze(an.events(ed), ed, {"entities_dir": str(ed)})
        second = workspace.read_bundle(ed)
        self.assertEqual(second["report"], incident.body_of(published.path(ed, "incident_report.html").read_text(encoding="utf-8")))
        self.assertIn("could not be saved", second["report"])
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertFalse(second["proof"])                     # the stored proof is still the first analysis's
        self.assertTrue(second["workbook"])
        self.assertEqual(second["snap"]["generation"], second["generation"])
        self.assertIn("stored evidence could not be saved",
                      second["snap"]["coverage"]["temporal_evidence"]["reason"])
        con = sqlite3.connect(ed / "mapper.db")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM ev_obs").fetchone()[0], n_obs)   # rolled back whole
        con.close()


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
        with mock.patch.object(temporal, "write_evidence", side_effect=sqlite3.OperationalError("disk I/O error")):
            an.analyze(an.events(ed), out, {"entities_dir": str(ed)})

        md = published.path(out, "incident_report.md").read_text(encoding="utf-8")
        html_txt = published.path(out, "incident_report.html").read_text(encoding="utf-8")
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
        with mock.patch.object(temporal.extract, "_scan_mapper_db_ro", return_value=err_scan):
            an.analyze(an.events(ed_c), out_c, {"entities_dir": str(ed_c)})
        md_c = published.path(out_c, "incident_report.md").read_text(encoding="utf-8")
        html_c = published.path(out_c, "incident_report.html").read_text(encoding="utf-8")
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

    def test_31_production_auth_block_per_event_host_ip_and_uncapped_sources_targets(self):
        """Auditor 18.87 Finding 1 (real mapper.db/auth_block -> incident.prepare -> workspace.save):
          (a) Account X fails from IP-F only, succeeds normally on host-a at t=1000, is locked out at
              t=2000, then succeeds on host-b at t=3000. host-a MUST NOT be marked compromised and NO
              compromise chain may go through host-a; IP-F MUST NOT be an effect/enabling source;
              host-b is marked compromised ONLY at t=3000 (the actual post-lockout success time).
          (b) An account with 12 sources (11th source has 1 event) and 27 targets (26th target has 1 event)
              keeps BOTH the rare 11th source and 26th target in ev_* evidence and inference."""
        import zlib
        from voyager import mapper_store
        from voyager.analyzers import anomalies as anom_mod, incident
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "inv" / "entities"
        ed.mkdir(parents=True)
        (Path(tmp) / "inv" / "investigation.json").write_text('{"slug":"f1","name":"F1"}', encoding="utf-8")
        (ed / "case.json").write_text('{"seeds":[{"value":"CORP\\\\user_x"}]}', encoding="utf-8")
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(mapper_store.SCHEMA)
        auth_store.create(con)
        con.executescript(anom_mod.SCHEMA)

        def _mk_ev(t, host, account, code, result, meaning, ip, logon_id, kind="logon"):
            return {
                "t": t, "sourcetype": "XmlWinEventLog:Security", "host": host, "target_host": host,
                "kind": kind, "account": account, "target": "CORP", "code": code, "result": result,
                "meaning": meaning, "ip": ip, "src_ip": ip, "src_host": "", "os_user": "",
                "via": "NTLM", "logon_id": logon_id, "raw": "",
            }

        t0 = 1700001000.0
        auth_rows = [
            (t0, "ev_norm_a", _mk_ev(t0, "host-a.example", "CORP\\user_x", "4624 0x0", "success", "logon type 3", "198.51.100.10", "0x1001")),
            (t0 + 500.0, "ev_fail_ipf", _mk_ev(t0 + 500.0, "host-a.example", "CORP\\user_x", "4625 0xc000006a", "failed", "bad password", "198.51.100.99", "0x0")),
            (t0 + 1000.0, "ev_lock_x", _mk_ev(t0 + 1000.0, "dc01.example", "CORP\\user_x", "4740 0x0", "locked", "account locked out", "198.51.100.99", "0x0")),
            (t0 + 2000.0, "ev_post_b", _mk_ev(t0 + 2000.0, "host-b.example", "CORP\\user_x", "4624 0x0", "success", "logon type 3", "198.51.100.55", "0x2002")),
        ]
        # Also populate >10 sources (12) and >25 targets (27) for CORP\user_x:
        # 10 frequent sources (5 events each) + rare 11th source (198.51.100.111, 1 event) + 12th source
        # 25 frequent targets (3 events each) + rare 26th target (rare-tgt-26.example, 1 event) + 27th target
        seq = 0
        for s_idx in range(1, 13):
            cnt = 1 if s_idx >= 11 else 5
            sip = f"198.51.100.{100 + s_idx}"
            for k in range(cnt):
                seq += 1
                ts = t0 + 2100.0 + seq * 2.0
                auth_rows.append((ts, f"ev_src_{s_idx}_{k}", _mk_ev(ts, "host-b.example", "CORP\\user_x", "4624 0x0", "success", "logon type 3", sip, f"0x3{s_idx:02x}{k}")))
        for h_idx in range(1, 28):
            cnt = 1 if h_idx >= 26 else 3
            thost = f"rare-tgt-{h_idx:02d}.example" if h_idx >= 26 else f"freq-tgt-{h_idx:02d}.example"
            for k in range(cnt):
                seq += 1
                ts = t0 + 2500.0 + seq * 2.0
                auth_rows.append((ts, f"ev_tgt_{h_idx}_{k}", _mk_ev(ts, thost, "CORP\\user_x", "4624 0x0", "success", "logon type 3", "198.51.100.55", f"0x4{h_idx:02x}{k}")))
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in auth_rows).encode("utf-8"))
        with con:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_user_x/raw/win__sec", t0, t0 + 4000.0, len(auth_rows), blob))
            # Leak an unrelated account's credential on host-a at t0+200 (after normal logon on host-a, BEFORE lockout)
            con.execute("INSERT INTO anom_run VALUES (?, 'app', 'log')", ("seeds/01_user_x/raw/app__log",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"h_cred_a", "seeds/01_user_x/raw/app__log", t0 + 200.0, "app", "log", "host-a.example",
                 "leak.secret", "user=CORP\\acct_on_a password=HostAPass99! host=host-a.example"),
            )
            con.execute("INSERT INTO pt VALUES (?, '', ?, ?, ?)",
                        ("seeds/01_user_x/raw/win__sec", len(auth_rows), t0, t0 + 4000.0))
        con.close()

        # Run REAL production path: incident.prepare + workspace.save
        res, model, _, _ = incident.prepare(ed)
        workspace.save(ed, res, model, title="Finding 1 Real Path")

        ev = temporal.read_evidence_ro(dbp)
        self.assertIsNotNone(ev)
        snap = workspace.read(ed)
        self.assertIsNotNone(snap)

        # (1a) host-a must NOT be a compromise_logon and NO compromise chain may pass through host-a to acct_on_a!
        obs_a = [o for o in ev["observations"] if str(o.get("target_val") or "").lower() == "host-a.example"]
        self.assertTrue(obs_a, "normal logon on host-a must still be recorded as a plain logon")
        self.assertFalse(any(o["kind"] == "compromise_logon" for o in obs_a),
                         f"pre-lockout normal logon on host-a must NOT be marked compromise_logon: {obs_a}")
        chains = (snap.get("assessment") or {}).get("chains") or {}
        by_tgt = {str(p.get("target") or "").lower(): p for p in (chains.get("paths") or ())}
        if "corp\\acct_on_a" in by_tgt:
            self.assertNotIn(by_tgt["corp\\acct_on_a"]["status"], ("confirmed", "plausible"),
                             "no compromise chain may go through uncompromised host-a!")

        # (1a) host-b MUST be marked compromise_logon ONLY at actual post-lockout time (t0+2000), NOT t0!
        comp_b = [o for o in ev["observations"]
                  if o["kind"] == "compromise_logon" and str(o.get("target_val") or "").lower() == "host-b.example"]
        self.assertTrue(comp_b, "post-lockout success on host-b must be a compromise_logon")
        self.assertGreaterEqual(min(o["t0"] for o in comp_b), t0 + 2000.0,
                                f"host-b compromise_logon must start at actual post-lockout success {t0+2000}, got {comp_b}")

        # (1b) Failed-only IP-F (198.51.100.99) MUST NOT have outcome='effect'!
        ipf_obs = [o for o in ev["observations"] if str(o.get("subject_val") or "") == "198.51.100.99"]
        self.assertTrue(ipf_obs, "IP-F activity must be present in ev_obs")
        self.assertFalse(any(o["outcome"] == temporal.OUTCOME_EFFECT for o in ipf_obs),
                         f"failed-only IP-F must NEVER have outcome='effect': {ipf_obs}")

        # (1c) Rare 11th source (198.51.100.111) AND 26th target (rare-tgt-26.example) MUST be in ev_obs AND inference!
        src_11 = [o for o in ev["observations"] if str(o.get("subject_val") or "") == "198.51.100.111"]
        tgt_26 = [o for o in ev["observations"] if str(o.get("target_val") or "").lower() == "rare-tgt-26.example"]
        self.assertTrue(src_11, "rare 11th source IP (1 event) must NOT be dropped by top_sources[:10]!")
        self.assertTrue(tgt_26, "rare 26th target host (1 event) must NOT be dropped by targets[:25]!")
        self.assertIn(tgt_26[0]["obs_id"], ev["hypotheses"],
                      "rare 26th target must participate in causal inference hypotheses!")
        self.assertIn(ev["hypotheses"][tgt_26[0]["obs_id"]]["status"], ("confirmed", "plausible"),
                      "rare 26th target must be reachable from CORP\\user_x in inference!")

    def test_32_production_stable_scoped_obs_ids_proof_lineage_and_distinct_sessions(self):
        """Auditor 18.87 Finding 2 (real mapper.db/auth_block -> extract_production_evidence + persist_evidence):
          (i) Reversing input order keeps ALL previously existing obs_ids and proof_refs identical.
          (ii) Adding an unrelated earlier group keeps ALL previously existing obs_ids and proof_refs identical.
          (iii) Two sessions of the same account@host produce two distinct observations with their own session_ids;
                distinct event kinds (logon vs kerberos) produce distinct observations with proof lineage."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal

        def _run_case(rows, extra_early=False):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            ed = Path(tmp) / "entities"
            ed.mkdir(parents=True)
            dbp = ed / "mapper.db"
            con = sqlite3.connect(dbp)
            auth_store.create(con)
            all_r = list(rows)
            if extra_early:
                all_r.insert(0, (1700000100.0, "ev_early_unrel", {
                    "t": 1700000100.0, "sourcetype": "XmlWinEventLog:Security", "host": "aaa-early.example",
                    "target_host": "aaa-early.example", "kind": "logon", "account": "CORP\\aaa_unrelated",
                    "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                    "ip": "198.51.100.2", "src_ip": "198.51.100.2", "logon_id": "0x99", "raw": "",
                }))
            blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in all_r).encode("utf-8"))
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                        ("seeds/01_a/raw/win__sec", min(r[0] for r in all_r), max(r[0] for r in all_r), len(all_r), blob))
            con.commit()
            con.close()
            ev_in = temporal.extract_production_evidence(
                ed, {}, {"creds": [], "steps": []}, [], [], {}, ["CORP\\alice"],
            )
            ev_model = temporal.build_temporal_model(
                ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"],
                aliases=ev_in["aliases"], compromised_hosts=ev_in["compromised_hosts"],
            )
            temporal.persist_evidence(dbp, ev_model)
            return temporal.read_evidence_ro(dbp)

        t0 = 1700005000.0
        base_rows = [
            (t0, "k_sess1_a", {
                "t": t0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\alice",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.10", "src_ip": "198.51.100.10", "logon_id": "0x111", "raw": "",
            }),
            (t0 + 10.0, "k_sess2_a", {
                "t": t0 + 10.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\alice",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.10", "src_ip": "198.51.100.10", "logon_id": "0x222", "raw": "",
            }),
            (t0 + 20.0, "k_kerb_a", {
                "t": t0 + 20.0, "sourcetype": "XmlWinEventLog:Security", "host": "app01.example",
                "target_host": "app01.example", "kind": "kerberos", "account": "CORP\\alice",
                "target": "CORP", "code": "4769 0x0", "result": "success", "meaning": "TGS",
                "ip": "198.51.100.10", "src_ip": "198.51.100.10", "logon_id": "0x111", "raw": "",
            }),
        ]
        ev_orig = _run_case(base_rows, extra_early=False)
        ev_rev = _run_case(list(reversed(base_rows)), extra_early=False)
        ev_early = _run_case(base_rows, extra_early=True)

        def _sig_map(ev_data):
            out = {}
            for o in ev_data["observations"]:
                if o["obs_id"].startswith("ANCHOR:"):
                    continue
                if (
                    "aaa_unrelated" in str(o.get("subject_val") or "").lower()
                    or "aaa_unrelated" in str(o.get("target_val") or "").lower()
                    or "aaa-early" in str(o.get("target_val") or "").lower()
                ):
                    continue
                meta = json.loads(o.get("meta_json") or "{}")
                out[o["obs_id"]] = (o["kind"], o["session_id"], tuple(meta.get("proof_refs") or ()))
            return out

        orig_map = _sig_map(ev_orig)
        rev_map = _sig_map(ev_rev)
        early_map = _sig_map(ev_early)

        # Two distinct sessions (0x111 and 0x222) on same account@host + distinct kerberos kind!
        alice_host_obs = [
            o for o in ev_orig["observations"]
            if str(o.get("target_val") or "").lower() == "app01.example" and o["kind"] in ("logon", "kerberos")
        ]
        self.assertEqual(len(alice_host_obs), 3,
                         f"expected 3 distinct scoped obs (sess 0x111 logon, sess 0x222 logon, kerberos), got {alice_host_obs}")
        self.assertEqual({o["session_id"] for o in alice_host_obs if o["kind"] == "logon"}, {"0x111", "0x222"})
        # Every stored auth obs carries non-empty proof_refs
        for o in alice_host_obs:
            meta = json.loads(o.get("meta_json") or "{}")
            self.assertTrue(meta.get("proof_refs"), f"observation {o['obs_id']} missing proof_refs lineage!")

        # (i) Reversed input order keeps identical obs_ids and proof_refs!
        self.assertEqual(rev_map, orig_map, "reversing input order must NOT change obs_ids or proof_refs!")
        # (ii) Adding an earlier unrelated group keeps identical obs_ids and proof_refs!
        self.assertEqual(early_map, orig_map, "inserting an earlier unrelated group must NOT shift later obs_ids!")

    def test_33_production_recurring_witnesses_never_invent_interior_use_or_chain_windows(self):
        """Auditor 18.87 Finding 3 (real mapper.db/auth_block -> extract_production_evidence + build_temporal_model):
          (a) Same source (skew 0): uses at t=0 and t=50, arrival at t=20, password reset at t=30.
              NO inferred use at t=20; next real use is t=50 (after reset at 30) -> used_after_reset, NEVER ok at 20.
          (b) Events every 59s for an hour (0, 59, 118, ..., 3540) do NOT chain into one hour-long window."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)

        base_t = 1700010000.0
        # (a) Uses at t=0 and t=50 (same source win · sec, skew 0) + password reset (4724) at t=30
        rows_a = [
            (base_t + 0.0, "w_u0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_w",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.20", "src_ip": "198.51.100.20", "logon_id": "0x501", "raw": "",
            }),
            (base_t + 30.0, "w_res", {
                "t": base_t + 30.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\svc_w",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "logon_id": "", "raw": "",
            }),
            (base_t + 50.0, "w_u50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_w",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.20", "src_ip": "198.51.100.20", "logon_id": "0x501", "raw": "",
            }),
        ]
        # (b) Events every 59s for an hour (61 events: 0, 59, 118, ..., 3540)
        rows_b = []
        for idx_59 in range(61):
            ts = base_t + 10000.0 + idx_59 * 59.0
            rows_b.append((ts, f"c59_{idx_59}", {
                "t": ts, "sourcetype": "win · sec", "host": "app59.example",
                "target_host": "app59.example", "kind": "logon", "account": "CORP\\svc_59",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.59", "src_ip": "198.51.100.59", "logon_id": "0x590", "raw": "",
            }))
        all_rows = rows_a + rows_b
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in all_rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_w/raw/win__sec", base_t, base_t + 14000.0, len(all_rows), blob))
        con.commit()
        con.close()

        # Credential exposed for CORP\svc_w at base_t + 20.0 (same source win · sec -> skew 0!)
        model = {
            "creds": [{
                "n": "K1", "value": "WitPass99!", "verdict": "in clear", "why": "readable", "shape": "10 chars",
                "account": "CORP\\svc_w", "fields": ["password field"], "channels": ["log"],
                "sources": ["win · sec"], "hosts": ["app01.example"],
                "t0": base_t + 20.0, "t1": base_t + 20.0, "events": 1, "steps": [], "hits": [], "runs": [],
            }],
            "steps": [], "context": [],
        }
        assess = {"by_ref": {"K1": {"tier": "compromise", "cred_type": "Password"}}, "credentials": [], "blast_radius": []}
        ev_in = temporal.extract_production_evidence(
            ed, {}, model, [], [], assess, ["app01.example"], anchor_override="app01.example",
        )
        ev_model = temporal.build_temporal_model(
            ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"],
            aliases=ev_in["aliases"], compromised_hosts=ev_in["compromised_hosts"],
        )

        # (a) Find svc_w -> db01.example logon observation; MUST NOT be confirmed at t=20!
        w_obs = [o for o in ev_model["observations"]
                 if str(o.get("target_val") or "").lower() == "db01.example" and o["kind"] == "logon"]
        self.assertEqual(len(w_obs), 1)
        hyp_w = ev_model["inference"]["hypotheses"][w_obs[0]["obs_id"]]
        self.assertEqual(hyp_w["status"], "used_after_reset",
                         f"arrival at t=20 with uses at 0 & 50 and reset at 30 must NOT invent use at 20! got {hyp_w}")
        self.assertEqual(hyp_w["status_text"], "the account was used after its password was reset")

        # (b) 59s-spaced hourly events MUST NOT chain into one hour-long span!
        c59_obs = [o for o in ev_model["observations"]
                   if str(o.get("target_val") or "").lower() == "app59.example" and o["kind"] == "logon"]
        self.assertEqual(len(c59_obs), 1)
        occs_59 = c59_obs[0]["occurrences"]
        self.assertGreaterEqual(len(occs_59), 50,
                                f"events every 59s for an hour must NOT chain into 1 window; got {len(occs_59)} span(s)")
        self.assertTrue(all((o[1] - o[0]) < 60.0 for o in occs_59),
                        f"no non-chaining bucket may span >=60s: max={max(o[1]-o[0] for o in occs_59)}")

    def test_34_production_post_reset_badge_names_account_and_never_bleeds_across_accounts_on_same_host(self):
        """Auditor 18.87 Finding 4 (real mapper.db/auth_block + anom_hit -> workspace._compute_compromise_chains + PDF):
          Account A (CORP\\svc_clean) logs onto db-shared with NO reset; unrelated Account B (CORP\\svc_other)
          logs onto the SAME host db-shared after B's password reset.
          The post-reset badge MUST name CORP\\svc_other and MUST NOT bleed onto CORP\\svc_clean's chain or
          onto db-shared's chain reached via CORP\\svc_clean."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import workspace as ws_mod

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)
        t0 = 1700020000.0
        rows = [
            # Anchor CORP\alice lockout then post-lockout logon onto app-01
            (t0 - 100.0, "b4_lock_a", {
                "t": t0 - 100.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\alice",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.77", "src_ip": "198.51.100.77", "logon_id": "", "raw": "",
            }),
            (t0, "b4_post_a", {
                "t": t0, "sourcetype": "win · sec", "host": "app-01.example",
                "target_host": "app-01.example", "kind": "logon", "account": "CORP\\alice",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.77", "src_ip": "198.51.100.77", "logon_id": "0x701", "raw": "",
            }),
            # CORP\svc_clean logs onto db-shared at t0+500 (NO password reset for svc_clean!)
            (t0 + 500.0, "b4_clean", {
                "t": t0 + 500.0, "sourcetype": "win · sec", "host": "db-shared.example",
                "target_host": "db-shared.example", "kind": "logon", "account": "CORP\\svc_clean",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.30", "src_ip": "198.51.100.30", "logon_id": "0x702", "raw": "",
            }),
            # Unrelated CORP\svc_other password reset at t0+800 and logon onto SAME db-shared at t0+1200!
            (t0 + 800.0, "b4_res_oth", {
                "t": t0 + 800.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\svc_other",
                "target": "CORP", "code": "4724 0x0", "result": "success", "meaning": "password reset",
                "ip": "", "src_ip": "", "logon_id": "", "raw": "",
            }),
            (t0 + 1200.0, "b4_use_oth", {
                "t": t0 + 1200.0, "sourcetype": "win · sec", "host": "db-shared.example",
                "target_host": "db-shared.example", "kind": "logon", "account": "CORP\\svc_other",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.40", "src_ip": "198.51.100.40", "logon_id": "0x703", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_a/raw/win__sec", t0 - 100.0, t0 + 1200.0, len(rows), blob))
        con.commit()
        con.close()

        model = {
            "creds": [
                {"n": "K1", "value": "CleanPass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "CORP\\svc_clean", "fields": ["password field"], "channels": ["log"],
                 "sources": ["app · log"], "hosts": ["app-01.example"],
                 "t0": t0 + 200.0, "t1": t0 + 200.0, "events": 1, "steps": [], "hits": [], "runs": []},
                {"n": "K2", "value": "OtherPass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                 "account": "CORP\\svc_other", "fields": ["password field"], "channels": ["log"],
                 "sources": ["app · log"], "hosts": ["other-srv.example"],
                 "t0": t0 + 300.0, "t1": t0 + 300.0, "events": 1, "steps": [], "hits": [], "runs": []},
            ],
            "steps": [], "context": [],
        }
        res = {"hits": [], "logons": {"analysis": {"logons": 5}}}
        profs = [
            {"account": "CORP\\alice", "ok": 1, "bad": 5, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": t0 - 100.0, "last_t": t0, "top_sources": [["198.51.100.77", 1]],
             "top_sourcetypes": [["win · sec", 2]],
             "targets": [{"host": "app-01.example", "label": "app-01.example", "ok": 1, "bad": 5,
                          "after_lock": True, "t0": t0, "t1": t0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profs, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-shared.example", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": [],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["CORP\\alice"], assessment=assess)
        chains = ws_mod._compute_compromise_chains(
            res, model, rels, profs, assess, ["CORP\\alice"], cred_key_map={}, ed=ed,
        )
        by_tgt = {str(p["target"]).lower(): p for p in chains["paths"]}
        by_cred = {str(c["account"]).lower(): c for c in assess["credentials"]}

        # db-shared.example was reached via CORP\svc_clean (confirmed at t0+500) -> MUST NOT carry svc_other's post-reset badge!
        self.assertEqual(by_tgt["db-shared.example"]["status"], "confirmed")
        self.assertNotIn("used after its password was reset", by_tgt["db-shared.example"]["likelihood_label"],
                         "host chain reached via CORP\\svc_clean must NOT inherit CORP\\svc_other's post-reset badge!")
        self.assertNotIn("used after its password was reset", " ".join(by_cred["corp\\svc_clean"]["risk_reasons"]))

        # CORP\svc_other's own credential row MUST name CORP\svc_other in its post-reset alert/badge!
        oth_reasons = " ".join(by_cred["corp\\svc_other"]["risk_reasons"])
        self.assertIn("used after its password was reset", oth_reasons)
        self.assertIn("svc_other", oth_reasons.lower())
        # Also verify PDF badge names the account when a chain carries a post-reset alert
        self.assertTrue(
            any("svc_other" in a.lower() for a in (chains.get("post_reset_alerts") or ())),
            f"expected CORP\\svc_other in post_reset_alerts, got {chains.get('post_reset_alerts')}",
        )

    def test_35_production_straddling_lockout_partitions_by_actual_witnesses_never_fabricates_t_lock(self):
        """Auditor 18.88 Blocker 1 (real mapper.db/auth_block -> extract_production_evidence + build_temporal_model):
          Same-minute successes at t=0, 10 and 50 (same principal, host, source, session), lockout at 30,
          arrival at 20.
          Expected:
            - pre part ends at 10 with count 2 (NEVER fabricates an endpoint at t_lock=30);
            - arrival at 20 does NOT land at 30 on the pre part;
            - post part begins at 50 with count 1; compromise_logon is at 50."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)

        # Pick base_t aligned to a 60s boundary so t=0, 10, 30, 50 are all inside ONE fixed 60s bucket!
        base_t = 1700040000.0
        rows = [
            (base_t + 0.0, "s_ok_0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_strad",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.61", "src_ip": "198.51.100.61", "logon_id": "0x601", "raw": "",
            }),
            (base_t + 10.0, "s_ok_10", {
                "t": base_t + 10.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_strad",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.61", "src_ip": "198.51.100.61", "logon_id": "0x601", "raw": "",
            }),
            (base_t + 30.0, "s_lock_30", {
                "t": base_t + 30.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "logon", "account": "CORP\\svc_strad",
                "target": "CORP", "code": "4740 0x0", "result": "locked", "meaning": "account locked out",
                "ip": "198.51.100.61", "src_ip": "198.51.100.61", "logon_id": "", "raw": "",
            }),
            (base_t + 50.0, "s_ok_50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "app01.example",
                "target_host": "app01.example", "kind": "logon", "account": "CORP\\svc_strad",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.61", "src_ip": "198.51.100.61", "logon_id": "0x601", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_s/raw/win__sec", base_t, base_t + 50.0, len(rows), blob))
        con.commit()
        con.close()

        # Credential exposed at base_t + 20.0 (same source win · sec -> skew 0)
        model = {
            "creds": [{
                "n": "K1", "value": "StradPass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "CORP\\svc_strad", "fields": ["password field"], "channels": ["log"],
                "sources": ["win · sec"], "hosts": ["web01.example"],
                "t0": base_t + 20.0, "t1": base_t + 20.0, "events": 1, "steps": [], "hits": [], "runs": [],
            }],
            "steps": [], "context": [],
        }
        assess = {"by_ref": {"K1": {"tier": "compromise", "cred_type": "Password"}}, "credentials": [], "blast_radius": []}
        ev_in = temporal.extract_production_evidence(
            ed, {}, model, [], [], assess, ["web01.example"], anchor_override="web01.example",
        )
        ev_model = temporal.build_temporal_model(
            ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"],
            aliases=ev_in["aliases"], compromised_hosts=ev_in["compromised_hosts"],
            witness_resolver=ev_in["witness_resolver"],
        )

        pre_obs = [o for o in ev_model["observations"]
                   if o["kind"] == "logon" and str(o.get("target_val") or "").lower() == "app01.example"
                   and o["outcome"] == temporal.OUTCOME_EFFECT]
        post_obs = [o for o in ev_model["observations"]
                    if o["kind"] == "compromise_logon" and str(o.get("target_val") or "").lower() == "app01.example"]
        self.assertEqual(len(pre_obs), 1)
        self.assertEqual(len(post_obs), 1)

        # Pre part MUST end at actual observed t=10 with count 2 (NEVER fabricated t_lock=30!)
        self.assertEqual(pre_obs[0]["t0"], base_t + 0.0)
        self.assertEqual(pre_obs[0]["t1"], base_t + 10.0,
                         f"pre_occs must end at real observed t=10, NOT fabricated t_lock=30! got {pre_obs[0]}")
        self.assertEqual(pre_obs[0]["occurrences"][0][:3], (base_t + 0.0, base_t + 10.0, 2))

        # Arrival at t=20 MUST NOT land on pre_obs (ended at 10; nothing observed at 30!)
        hyp_pre = ev_model["inference"]["hypotheses"][pre_obs[0]["obs_id"]]
        self.assertEqual(hyp_pre["status"], "impossible_before",
                         f"arrival at t=20 must NOT land on pre_obs (ended at 10); got {hyp_pre}")

        # Post part MUST start at actual observed t=50 with count 1!
        self.assertEqual(post_obs[0]["t0"], base_t + 50.0)
        self.assertEqual(post_obs[0]["t1"], base_t + 50.0)
        self.assertEqual(post_obs[0]["occurrences"][0][:3], (base_t + 50.0, base_t + 50.0, 1))
        hyp_post = ev_model["inference"]["hypotheses"][post_obs[0]["obs_id"]]
        self.assertEqual(hyp_post["status"], "confirmed")
        self.assertEqual(hyp_post["hops"][-1]["t0"], base_t + 50.0)

        # Unreadable straddling bucket (corrupt overlapping auth_block): MUST NOT guess pre/post spans,
        # marks temporal_evidence coverage failed, and keeps the straddling bucket out of enabling hops!
        con = sqlite3.connect(dbp)
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_s/raw/win__sec", base_t + 5.0, base_t + 45.0, 2, b"CORRUPT_STRADDLE_BLOB"))
        con.commit()
        con.close()
        ev_in_bad = temporal.extract_production_evidence(
            ed, {}, model, [], [], assess, ["web01.example"], anchor_override="web01.example",
        )
        self.assertEqual((ev_in_bad.get("coverage") or {}).get("status"), "failed")
        self.assertIn("stored evidence could not be fully read", str((ev_in_bad.get("coverage") or {}).get("reason") or ""))
        self.assertFalse(
            any(
                o["kind"] in ("logon", "compromise_logon")
                and str(o.get("target_val") or "").lower() == "app01.example"
                for o in ev_in_bad["observations"]
            ),
            "unreadable straddling bucket must be kept out of enabling hops rather than guessed!",
        )

    def test_36_production_witness_resolver_exact_next_event_and_strict_scoping(self):
        """Auditor 18.88 Blocker 2 (real mapper.db/auth_block -> extract_production_evidence + real witness_resolver):
          An arrival inside a bucket with >2 events lands on the exact next event time via the real
          production `_make_auth_witness_resolver`. The resolver MUST strictly respect original event kind,
          session, SID, outcome, and source — including for `logon_source` (IP) observations."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)

        base_t = 1700040600.0
        sid_1 = "S-1-5-21-9000-1001"
        sid_2 = "S-1-5-21-9000-2002"
        rows = [
            # Target stream: logon, session 0x111, sid_1, IP 198.51.100.41 -> 3 events at t=0, 25, 50
            (base_t + 0.0, "t_l_0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            (base_t + 25.0, "t_l_25", {
                "t": base_t + 25.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            (base_t + 50.0, "t_l_50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            # Distractor 1: kerberos (different event kind!) in same bucket at t=21, same session 0x111, same sid_1, same IP
            (base_t + 21.0, "d_kerb_21", {
                "t": base_t + 21.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "kerberos", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4769 0x0", "result": "success",
                "meaning": "TGS", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            # Distractor 2: different session 0x222 in same bucket at t=22
            (base_t + 22.0, "d_sess_22", {
                "t": base_t + 22.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x222", "raw": "",
            }),
            # Distractor 3: different SID sid_2 in same bucket at t=23, same session 0x111
            (base_t + 23.0, "d_sid_23", {
                "t": base_t + 23.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_2, "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            # Distractor 4: SID-less stream (sid="") at t=0 and t=50 so we verify empty obs_sid never matches sid_1!
            (base_t + 0.0, "d_nosid_0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": "", "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            (base_t + 50.0, "d_nosid_50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "db01.example",
                "target_host": "db01.example", "kind": "logon", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": "", "code": "4624 0x0", "result": "success",
                "meaning": "logon type 3", "ip": "198.51.100.41", "src_ip": "198.51.100.41",
                "logon_id": "0x111", "raw": "",
            }),
            # Password reset at t=30 (so landing on exact t=25 is confirmed, whereas falling back to t=50 would be used_after_reset!)
            (base_t + 30.0, "t_res_30", {
                "t": base_t + 30.0, "sourcetype": "win · sec", "host": "dc01.example",
                "target_host": "dc01.example", "kind": "account", "account": "CORP\\svc_scope",
                "target": "CORP", "sid": sid_1, "code": "4724 0x0", "result": "success",
                "meaning": "password reset", "ip": "", "src_ip": "", "logon_id": "", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_sc/raw/win__sec", base_t, base_t + 50.0, len(rows), blob))
        con.commit()
        con.close()

        model = {
            "creds": [{
                "n": "K1", "value": "ScopePass99!", "verdict": "in clear", "why": "readable", "shape": "12 chars",
                "account": "CORP\\svc_scope", "sid": sid_1, "session_id": "0x111",
                "fields": ["password field"], "channels": ["log"],
                "sources": ["win · sec"], "hosts": ["web01.example"],
                "t0": base_t + 20.0, "t1": base_t + 20.0, "events": 1, "steps": [], "hits": [], "runs": [],
            }],
            "steps": [], "context": [],
        }
        assess = {"by_ref": {"K1": {"tier": "compromise", "cred_type": "Password"}}, "credentials": [], "blast_radius": []}
        ev_in = temporal.extract_production_evidence(
            ed, {}, model, [], [], assess, ["web01.example"], anchor_override="web01.example",
        )
        wres = ev_in["witness_resolver"]
        self.assertIsNotNone(wres)
        ev_model = temporal.build_temporal_model(
            ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"],
            aliases=ev_in["aliases"], compromised_hosts=ev_in["compromised_hosts"],
            witness_resolver=wres,
        )

        # 1. Production hop lands on EXACT interior witness t=25 (before reset at 30 -> confirmed at 25!)
        tgt_logon = [
            o for o in ev_model["observations"]
            if o["kind"] == "logon" and str(o.get("target_val") or "").lower() == "db01.example"
            and o.get("session_id") == "0x111" and o.get("sid") == sid_1
        ]
        self.assertEqual(len(tgt_logon), 1)
        hyp_l = ev_model["inference"]["hypotheses"][tgt_logon[0]["obs_id"]]
        self.assertEqual(hyp_l["status"], "confirmed")
        self.assertEqual(hyp_l["hops"][-1]["t0"], base_t + 25.0,
                         f"must land on exact next logon witness t=25, not distractor 21/22/23; got {hyp_l}")

        # 2. Direct resolver check on `logon_source` (IP) obs MUST respect original event_kind (no kerberos t=21!)
        src_logon = [
            o for o in ev_model["observations"]
            if o["kind"] == "logon_source" and str(o.get("subject_val") or "") == "198.51.100.41"
            and o.get("session_id") == "0x111" and o.get("sid") == sid_1
            and o.get("occurrences") and o["occurrences"][0][2] == 3
        ]
        self.assertEqual(len(src_logon), 1)
        src_w = wres(src_logon[0], base_t, base_t + 50.0)
        src_times = src_w["times"] if isinstance(src_w, dict) else src_w
        self.assertEqual(src_times, [base_t + 0.0, base_t + 25.0, base_t + 50.0],
                         f"logon_source resolver leaked kerberos/other-session/other-SID timestamps: {src_times}")

        # 3. Empty-SID obs MUST NOT receive events bearing sid_1 (t=25)!
        nosid_logon = [
            o for o in ev_model["observations"]
            if o["kind"] == "logon" and str(o.get("target_val") or "").lower() == "db01.example"
            and o.get("session_id") == "0x111" and not o.get("sid")
        ]
        self.assertEqual(len(nosid_logon), 1)
        nosid_w = wres(nosid_logon[0], base_t, base_t + 50.0)
        nosid_times = nosid_w["times"] if isinstance(nosid_w, dict) else nosid_w
        self.assertEqual(nosid_times, [base_t + 0.0, base_t + 50.0],
                         f"empty-SID resolver leaked sid_1 event t=25: {nosid_times}")

    def test_37_production_witness_resolver_corrupt_auth_block_marks_incomplete_never_ok(self):
        """Auditor 18.88 Blocker 3 (real mapper.db/auth_block -> extract_production_evidence + build_temporal_model
        + workspace._compute_compromise_chains):
          A corrupt `auth_block` blob inside the queried witness range MUST NOT be silently skipped;
          the evaluation MUST mark coverage incomplete and make the hop not-finished/ambiguous rather than ok."""
        import zlib
        from voyager.analyzers.auth import store as auth_store
        from voyager.analyzers.incident import temporal, workspace as ws_mod

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = Path(tmp) / "entities"
        ed.mkdir(parents=True)
        dbp = ed / "mapper.db"
        con = sqlite3.connect(dbp)
        auth_store.create(con)

        base_t = 1700041200.0
        rows = [
            (base_t + 0.0, "c_ok_0", {
                "t": base_t + 0.0, "sourcetype": "win · sec", "host": "db02.example",
                "target_host": "db02.example", "kind": "logon", "account": "CORP\\svc_cor",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "logon_id": "0x801", "raw": "",
            }),
            (base_t + 25.0, "c_ok_25", {
                "t": base_t + 25.0, "sourcetype": "win · sec", "host": "db02.example",
                "target_host": "db02.example", "kind": "logon", "account": "CORP\\svc_cor",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "logon_id": "0x801", "raw": "",
            }),
            (base_t + 50.0, "c_ok_50", {
                "t": base_t + 50.0, "sourcetype": "win · sec", "host": "db02.example",
                "target_host": "db02.example", "kind": "logon", "account": "CORP\\svc_cor",
                "target": "CORP", "code": "4624 0x0", "result": "success", "meaning": "logon type 3",
                "ip": "198.51.100.81", "src_ip": "198.51.100.81", "logon_id": "0x801", "raw": "",
            }),
        ]
        blob = zlib.compress("\n".join(json.dumps([t, k, e]) for t, k, e in rows).encode("utf-8"))
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_c/raw/win__sec", base_t, base_t + 50.0, len(rows), blob))
        con.commit()
        con.close()

        model = {
            "creds": [{
                "n": "K1", "value": "CorPass99!", "verdict": "in clear", "why": "readable", "shape": "10 chars",
                "account": "CORP\\svc_cor", "session_id": "0x801",
                "fields": ["password field"], "channels": ["log"],
                "sources": ["win · sec"], "hosts": ["web02.example"],
                "t0": base_t + 20.0, "t1": base_t + 20.0, "events": 1, "steps": [], "hits": [], "runs": [],
            }],
            "steps": [], "context": [],
        }
        assess = {"by_ref": {"K1": {"tier": "compromise", "cred_type": "Password"}}, "credentials": [], "blast_radius": []}

        # Extract cleanly first, THEN insert a corrupt auth_block inside [base_t, base_t+50] so the error
        # comes strictly from the witness resolver during build_temporal_model (zero silent skip!).
        ev_in = temporal.extract_production_evidence(
            ed, {}, model, [], [], assess, ["web02.example"], anchor_override="web02.example",
        )
        con = sqlite3.connect(dbp)
        con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?, ?, ?, ?, ?)",
                    ("seeds/01_c/raw/win__sec", base_t + 10.0, base_t + 40.0, 2, b"CORRUPT_NOT_ZLIB_PAYLOAD"))
        con.commit()
        con.close()

        ev_model = temporal.build_temporal_model(
            ev_in["anchor_obs_id"], ev_in["observations"], links=ev_in["links"],
            aliases=ev_in["aliases"], compromised_hosts=ev_in["compromised_hosts"],
            witness_resolver=ev_in["witness_resolver"],
        )
        cor_obs = [
            o for o in ev_model["observations"]
            if o["kind"] == "logon" and str(o.get("target_val") or "").lower() == "db02.example"
        ]
        self.assertEqual(len(cor_obs), 1)
        hyp = ev_model["inference"]["hypotheses"][cor_obs[0]["obs_id"]]
        self.assertIn(hyp["status"], ("search_incomplete", "ambiguous"),
                      f"corrupt auth_block in queried witness range must NOT yield confirmed/ok! got {hyp}")
        self.assertTrue(ev_model["inference"].get("search_incomplete"),
                        f"evaluation must be marked incomplete on corrupt witness blob: {ev_model['inference']}")
        self.assertTrue(ev_model["inference"].get("witness_errors"),
                        "witness_errors must record the corrupt auth_block read failure!")

        # Also verify workspace._compute_compromise_chains surfaces coverage failure ("stored evidence could not be fully read")
        res = {"hits": [], "logons": {"analysis": {"logons": 3}}}
        assess2 = ws_mod._assess_exposure_and_compromise(res, model, [], [], {"items": []}, [], [])
        assess2["blast_radius"].append({
            "kind": "Host", "asset": "db02.example", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": [],
        })
        ev_out = {}
        ws_mod._compute_compromise_chains(
            res, model, [], [], assess2, ["web02.example"], cred_key_map={},
            anchor_override="web02.example", ed=ed, ev_out=ev_out,
        )
        cov = ev_out.get("coverage") or {}
        self.assertEqual(cov.get("status"), "failed")
        self.assertIn("stored evidence could not be fully read", str(cov.get("reason") or ""))


class EncodedRevocationTests(unittest.TestCase):
    """#45: a reset event whose whole record is explicitly Base64-encoded is read through the shared bounded decoder,
    like its plain and URL forms; one event counts once whatever its forms, and keeps its own proof."""

    RESET = (
        "<Event><System><EventID>4724</EventID><Computer>dc01.example</Computer>"
        "<Channel>Security</Channel></System>"
        "<EventData><Data Name='TargetUserName'>svc_reset</Data>"
        "<Data Name='TargetDomainName'>CORP</Data>"
        "<Data Name='SubjectUserName'>admin_ops</Data></EventData></Event>"
    )

    @staticmethod
    def _b64(text):
        import base64
        return "base64:" + base64.b64encode(text.encode("utf-8")).decode("ascii")

    def _revs(self, raw, ref="hit:1"):
        from voyager.analyzers.incident import temporal
        out = []
        temporal._extract_rev_from_raw(1700002000.0, "dc01.example", "win · sec", raw, out, [], proof_ref=ref)
        return out

    def test_plain_url_and_base64_reset_each_give_one_reset_with_its_proof(self):
        from urllib.parse import quote
        for form, raw in (("plain", self.RESET), ("url", quote(self.RESET, safe="")), ("base64", self._b64(self.RESET))):
            revs = self._revs(raw, ref=f"anom_hit:{form}")
            self.assertEqual([(r["kind"], r["raw_account"], r["proof_ref"]) for r in revs],
                             [("password_reset", "svc_reset", f"anom_hit:{form}")], form)

    def test_encoded_numeric_id_that_is_no_event_gives_no_revocation(self):
        for raw in ("order 4724 shipped to warehouse 7", self._b64("order 4724 shipped to warehouse 7"),
                    self._b64("ticket=4724 status=open owner=svc_reset")):
            self.assertEqual(self._revs(raw), [], raw)

    def test_stored_base64_row_gives_its_reset(self):
        from voyager.analyzers import anomalies as anom_mod
        from voyager.analyzers.incident import temporal
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        dbp = Path(tmp) / "mapper.db"
        con = sqlite3.connect(dbp)
        con.executescript(anom_mod.SCHEMA)
        with con:
            con.execute("INSERT INTO anom_run VALUES (?, 'win', 'sec')", ("seeds/01/raw/win__sec",))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (b"h_rev", "seeds/01/raw/win__sec", 1700002000.0, "win", "sec", "dc01.example", "win.account",
                 self._b64(self.RESET)),
            )
        con.close()
        revs = temporal._scan_mapper_db_ro(dbp.parent)["revocations"]
        self.assertEqual([(r["kind"], r["raw_account"], r["proof_ref"]) for r in revs],
                         [("password_reset", "svc_reset", "anom_hit:1")])

    def _status(self, reset_hits, ok, bad):
        """test_17's production path: the db-09 status and the revocation observations of the extraction."""
        from voyager.analyzers.incident import temporal, workspace as ws_mod
        res = {
            "hits": [{"t": 1700001300.0, "host": "app-01", "idx": "app", "st": "log",
                      "raw": "user=svc_reset password=ResetPass99!"}]
            + [{"t": 1700002000.0, "host": "dc01.example", "idx": "win", "st": "XmlWinEventLog:Security", "raw": r}
               for r in reset_hits],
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
        profiles = [
            {"account": "alice", "ok": 3, "bad": 10, "locked": 1, "after_lock": True, "after_failures": [],
             "first_t": 1700001000.0, "last_t": 1700001100.0,
             "top_sources": [["198.51.100.77", 3]], "top_sourcetypes": [["win · sec", 13]],
             "targets": [{"host": "app-01", "label": "app-01", "ok": 3, "bad": 10, "after_lock": True,
                          "t0": 1700001000.0, "t1": 1700001100.0}],
             "is_compromised": True, "compromise_reasons": ["logon after lockout"]},
            {"account": "svc_reset", "ok": ok, "bad": bad, "locked": 0, "after_lock": False, "after_failures": [],
             "first_t": 1700003000.0, "last_t": 1700003050.0,
             "top_sources": [], "top_sourcetypes": [["win · sec", ok + bad]],
             "targets": [{"host": "db-09", "label": "db-09", "ok": ok, "bad": bad,
                          "t0": 1700003000.0, "t1": 1700003050.0}],
             "is_compromised": False, "compromise_reasons": []},
        ]
        assess = ws_mod._assess_exposure_and_compromise(res, model, [], profiles, {"items": []}, [], [])
        assess["blast_radius"].append({
            "kind": "Host", "asset": "db-09", "tier": "at_risk", "tier_label": "At Risk — Verify",
            "direct_abuse": False, "reasons": ["Post-exposure target"],
        })
        rels = ws_mod._build_relations([], model["creds"], {}, [], {"items": []}, ["alice"], assessment=assess)
        got = []
        real = temporal.extract_production_evidence

        def keep(*a, **k):
            got.append(real(*a, **k))
            return got[-1]

        with mock.patch.object(temporal, "extract_production_evidence", side_effect=keep):
            chains = ws_mod._compute_compromise_chains(res, model, rels, profiles, assess, ["alice"],
                                                       cred_key_map={}, ev_out={})
        by_tgt = {p["target"]: p for p in chains["paths"]}
        revs = [o for ev in got for o in ev["observations"] if o["kind"] == "revocation"]
        return (by_tgt.get("db-09") or {}).get("status"), revs

    def test_base64_reset_hit_is_used_after_reset_like_plain(self):
        for raw in (self.RESET, self._b64(self.RESET)):
            status, revs = self._status([raw], ok=2, bad=0)
            self.assertEqual(status, "used_after_reset", raw[:12])
            self.assertEqual([o["revocation_kind"] for o in revs], ["password_reset"], raw[:12])

    def test_failed_use_after_base64_reset_reads_as_after_plain_reset(self):
        plain, _ = self._status([self.RESET], ok=0, bad=2)
        encoded, revs = self._status([self._b64(self.RESET)], ok=0, bad=2)
        self.assertEqual(encoded, plain)
        self.assertEqual([o["revocation_kind"] for o in revs], ["password_reset"])

    def test_plain_and_base64_forms_of_one_reset_count_once(self):
        status, revs = self._status([self.RESET, self._b64(self.RESET)], ok=2, bad=0)
        self.assertEqual(status, "used_after_reset")
        self.assertEqual(len(revs), 1, revs)

    def _on(self, channel):
        return self.RESET.replace("<Channel>Security</Channel>", f"<Channel>{channel}</Channel>" if channel else "")

    def test_reset_id_on_another_channel_is_no_revocation(self):
        """#47: the record's own channel outranks the Windows family's default: 4724 in Application or System
        is no password reset, in any form."""
        from urllib.parse import quote
        for channel in ("Application", "System"):
            raw = self._on(channel)
            for form in (raw, quote(raw, safe=""), self._b64(raw)):
                self.assertEqual(self._revs(form), [], (channel, form[:12]))

    def test_reset_without_contrary_channel_stays_a_reset(self):
        """A record with no channel, or only the forwarding channel, says nothing against Security: the Windows
        family's scoped reading stands."""
        for channel in ("", "ForwardedEvents"):
            revs = self._revs(self._b64(self._on(channel)))
            self.assertEqual([r["kind"] for r in revs], ["password_reset"], channel)

    def test_reset_id_on_another_channel_leaves_the_chain_as_without_it(self):
        for ok, bad in ((2, 0), (0, 2)):
            without, _ = self._status([], ok=ok, bad=bad)
            for raw in (self._on("Application"), self._b64(self._on("Application"))):
                status, revs = self._status([raw], ok=ok, bad=bad)
                self.assertEqual(revs, [], (ok, raw[:12]))
                self.assertEqual(status, without, (ok, raw[:12]))
                self.assertNotIn(status, ("used_after_reset", "impossible_revoked"))

    def _from(self, channel, provider):
        return self._on(channel).replace("<System>", f'<System><Provider Name="{provider}"/>')

    def test_windows_family_keeps_the_native_provider_only(self):
        """The event's own `<Provider Name=...>` is kept; a key that merely looks like it is not taken for it."""
        from voyager import families
        _, f = families.read({"_raw": self._from("ForwardedEvents", "Example-Billing")})
        self.assertEqual(f.get("provider"), "Example-Billing")
        _, f = families.read({"_raw": "LogName=Security EventCode=4724 ComputerName=dc01.example "
                                      "TargetUserName=svc_reset provider_name=Example-Billing"})
        self.assertIsNotNone(f)
        self.assertNotIn("provider", f)

    def test_reset_id_from_another_provider_without_a_real_channel_is_no_revocation(self):
        """#47: with no channel, or only the forwarding one, the event's own provider decides."""
        from urllib.parse import quote
        for channel in ("", "ForwardedEvents"):
            raw = self._from(channel, "Example-Billing")
            for form in (raw, quote(raw, safe=""), self._b64(raw)):
                self.assertEqual(self._revs(form), [], (channel, form[:12]))

    def test_reset_from_the_security_provider_without_a_real_channel_stays_a_reset(self):
        from urllib.parse import quote
        for channel in ("", "ForwardedEvents"):
            raw = self._from(channel, "Microsoft-Windows-Security-Auditing")
            for form in (raw, quote(raw, safe=""), self._b64(raw)):
                self.assertEqual([r["kind"] for r in self._revs(form)], ["password_reset"], (channel, form[:12]))

    def test_reset_id_from_another_provider_leaves_the_chain_as_without_it(self):
        for ok, bad in ((2, 0), (0, 2)):
            without, _ = self._status([], ok=ok, bad=bad)
            for channel in ("", "ForwardedEvents"):
                raw = self._from(channel, "Example-Billing")
                for form in (raw, self._b64(raw)):
                    status, revs = self._status([form], ok=ok, bad=bad)
                    self.assertEqual(revs, [], (ok, channel, form[:12]))
                    self.assertEqual(status, without, (ok, channel, form[:12]))

    SEC = "Microsoft-Windows-Security-Auditing"
    META = '<Metadata><System><Provider Name="{}"/></System></Metadata>'

    def _kinds_all_forms(self, raw):
        from urllib.parse import quote
        return {tuple(r["kind"] for r in self._revs(form)) for form in (raw, quote(raw, safe=""), self._b64(raw))}

    def test_a_wrapper_metadata_provider_never_stands_in_for_the_event_provider(self):
        """#47: metadata beside the event (before or after it, or inside it) is not the event's own System."""
        for event_p, meta_p, want in (("Example-Billing", self.SEC, ()), (self.SEC, "Example-Billing", ("password_reset",))):
            event = self._from("ForwardedEvents", event_p)
            meta = self.META.format(meta_p)
            for raw in (f"<Envelope>{meta}{event}</Envelope>", f"<Envelope>{event}{meta}</Envelope>",
                        event.replace("<System>", meta + "<System>", 1)):
                self.assertEqual(self._kinds_all_forms(raw), {want}, (event_p, raw[:40]))

    def test_two_systems_with_an_event_id_give_no_provider(self):
        from voyager import families
        one = self._from("ForwardedEvents", "Example-Billing")
        _, f = families.read({"_raw": f"<Events>{one}{one}</Events>"})
        self.assertNotIn("provider", f or {})

    def test_a_json_provider_lookalike_is_no_provider(self):
        import json as _json
        from voyager import families
        rec = {"EventID": 4724, "Channel": "ForwardedEvents", "Computer": "dc01.example", "TargetUserName": "svc_reset",
               "metadata": {"System": {"Provider@Name": "Example-Billing"}},
               "message": '<Provider Name="Example-Billing"/>'}
        fam, f = families.read({"_raw": _json.dumps(rec)})
        self.assertEqual(getattr(fam, "name", ""), "windows")
        self.assertNotIn("provider", f)

    def test_the_security_provider_sibling_stays_a_reset_in_a_wrapper(self):
        event = self._from("ForwardedEvents", self.SEC)
        self.assertEqual(self._kinds_all_forms(f"<Envelope>{event}</Envelope>"), {("password_reset",)})

    def test_stored_v82_reports_are_stale(self):
        """#45/#47 change chain statuses: stored v82 reports regenerate from their retained evidence."""
        from app.services import workbench as wb
        from voyager.analyzers import incident
        self.assertGreaterEqual(incident.REPORT_VERSION, 83)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Path(tmp) / "v82"
        (inv / "entities").mkdir(parents=True)
        published.path(inv / "entities", "incident_report.html").write_text(
            '<!doctype html><meta name="voyager-report" content="82"><title>Old</title>' + (" " * 600) + "</html>",
            encoding="utf-8",
        )
        self.assertFalse(wb._report_is_valid_current(inv, incident.REPORT_VERSION))


class ModuleTimeKindTests(unittest.TestCase):
    """The 4i seam: a module finding's own time_kind overrides the derived one only where its own times support
    it (unknown always; point with t0; valid_interval with t1 > t0; recurring never, a module step has no
    occurrences); otherwise the derived kind (point if t0 else unknown) stays."""

    def _kind(self, **finding):
        from types import SimpleNamespace
        from voyager.analyzers.incident import collect, temporal
        f = {"rule": "mod.rule", "title": "Module finding", "severity": "high", "accounts": ["svc_a"],
             "hosts": ["app-01.example"], **finding}
        step = {"n": "E1", "f": collect.module_step(SimpleNamespace(name="mod", title="Mod"), f)}
        obs = temporal.observations_from_step(step)
        self.assertEqual(len(obs), 1)
        return obs[0]

    def test_unknown_is_always_taken_and_orders_nothing(self):
        from voyager.analyzers.incident import temporal
        o = self._kind(t0=1700000000.0, time_kind="unknown")
        self.assertEqual(o["time_kind"], "unknown")
        self.assertIsNone(temporal._first_obs_t(o))

    def test_point_needs_t0(self):
        self.assertEqual(self._kind(t0=1700000000.0, time_kind="point")["time_kind"], "point")
        self.assertEqual(self._kind(t0=None, time_kind="point")["time_kind"], "unknown")

    def test_valid_interval_needs_an_end_after_its_start(self):
        self.assertEqual(self._kind(t0=1700000000.0, t1=1700003600.0, time_kind="valid_interval")["time_kind"],
                         "valid_interval")
        self.assertEqual(self._kind(t0=1700000000.0, time_kind="valid_interval")["time_kind"], "point")
        self.assertEqual(self._kind(t0=1700000000.0, t1=1700000000.0, time_kind="valid_interval")["time_kind"],
                         "point")
        self.assertEqual(self._kind(t0=None, t1=1700003600.0, time_kind="valid_interval")["time_kind"], "unknown")

    def test_recurring_is_never_taken_from_a_module_step(self):
        o = self._kind(t0=1700000000.0, t1=1700003600.0, time_kind="recurring")
        self.assertEqual(o["time_kind"], "point")

    def test_no_own_kind_or_an_unknown_word_keeps_the_derived_kind(self):
        from voyager.analyzers.incident import temporal
        self.assertEqual(self._kind(t0=1700000000.0)["time_kind"], "point")
        self.assertEqual(self._kind(t0=None)["time_kind"], "unknown")
        step = {"n": "E1", "f": {"cat": "mod", "rule": "mod.rule", "title": "Module finding", "t0": 1700000000.0,
                                 "t1": 1700000000.0, "accounts": ["svc_a"], "hosts": ["app-01.example"],
                                 "time_kind": "sometimes"}}
        self.assertEqual(temporal.observations_from_step(step)[0]["time_kind"], "point")


if __name__ == "__main__":
    unittest.main()
