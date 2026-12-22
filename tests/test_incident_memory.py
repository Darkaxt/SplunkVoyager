"""Tests for incident report streaming/memory fixes: byte-for-byte output equality and bounded allocation."""
import sqlite3

from voyager.analyzers.incident import doc, pages
from voyager.analyzers.incident.workspace import store


def test_streaming_doc_and_outside_match_monolithic(tmp_path):
    blocks = [
        ("h", 1, "Synthetic Case", None),
        ("p", [("b", "Summary"), ": value SECRET123 in prose"]),
        ("h", 2, "Credentials found", None),
        ("table", ["Ref", "Value"], [["K1", [("code", "SECRET123")]]], None),
        ("h", 2, "Events", None),
        ("raw_iter", ["<section>", "<pre>line1 SECRET123</pre>", "<pre>line2 SECRET123</pre>", "</section>"], None),
    ]
    mask = lambda s: s.replace("SECRET123", "K1")

    # HTML streaming matches monolithic
    html_mono = pages._outside(pages.page_of("T", doc.to_html(blocks)), "<h2>Credentials found</h2>", "<h2", mask)
    html_stream = "".join(
        pages._outside_iter(
            pages.iter_page_of("T", doc.iter_html(blocks)),
            "<h2>Credentials found</h2>", "<h2", mask, buf_limit=32,
        )
    )
    assert html_stream == html_mono
    # Clear value preserved in Credentials found, masked outside
    assert "<code>SECRET123</code>" in html_stream
    assert "value K1 in prose" in html_stream
    assert "line1 K1" in html_stream

    # Markdown streaming matches monolithic
    md_mono = pages._outside(doc.to_markdown(blocks), "\n## Credentials found", "\n## ", mask)
    md_stream = "".join(
        pages._outside_iter(doc.iter_markdown(blocks), "\n## Credentials found", "\n## ", mask, buf_limit=32)
    )
    assert md_stream == md_mono

    # iter_html_body_from_file matches body_of byte-for-byte
    p = tmp_path / "incident_report.html"
    p.write_text(html_stream, encoding="utf-8", newline="\n")
    body_stream = "".join(pages.iter_html_body_from_file(p, chunk_size=19))
    assert body_stream == pages.body_of(html_stream)

    # StreamText round-trips through workspace.store._put_value/_value identically to str
    db = tmp_path / "m.db"
    con = sqlite3.connect(db)
    try:
        con.executescript(store.SCHEMA)
        with con:
            store._put_value(con, "report_html", store.StreamText(lambda: pages.iter_html_body_from_file(p, chunk_size=19)))
        assert store._value(con, "report_html") == pages.body_of(html_stream)
    finally:
        con.close()


def test_mask_data_in_place_matches_mask_data():
    import copy
    from voyager import cred_seeds
    src = {
        "a": "SECRET123 here",
        "SECRET123_key": ["x", {"inner": ("SECRET123", 42, None)}],
        "episodes": [{"events": [[1, "h", "raw SECRET123", "sum", {"k": "SECRET123"}]]}],
    }
    mask = lambda s: s.replace("SECRET123", "K1")
    expected = cred_seeds.mask_data(copy.deepcopy(src), mask)
    ep_list = src["episodes"]
    result = cred_seeds.mask_data_in_place(src, mask)
    assert result == expected
    assert result is src
    assert result["episodes"] is ep_list


def test_lazy_hit_and_step_events_do_not_hold_raw_in_dict(tmp_path):
    from voyager.analyzers.anomalies.detect import _LazyHit, _RawHitReader
    from voyager.analyzers.incident.model import StepEvents
    db = tmp_path / "mapper.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE anom_hit (id INTEGER PRIMARY KEY, raw TEXT)")
    con.executemany("INSERT INTO anom_hit (id, raw) VALUES (?, ?)", [(1, "GET /a?x=1"), (2, "GET /b?y=2")])
    con.commit()
    con.close()

    reader = _RawHitReader(db, batch_size=2)
    h1 = _LazyHit(reader, 1, t=100.0, host="web-01")
    h2 = _LazyHit(reader, 2, t=200.0, host="web-02")
    # 'raw' is not materialized in dict storage, yet resolves transparently
    assert not dict.__contains__(h1, "raw")
    assert "raw" in h1
    assert h1["raw"] == "GET /a?x=1"
    assert h2.get("raw") == "GET /b?y=2"
    assert not dict.__contains__(h1, "raw")

    ev = StepEvents([h1, h2], [(100.0, True, 0), (150.0, False, ("dc-01", "logon raw")), (200.0, True, 1)])
    assert len(ev) == 3
    assert bool(ev)
    assert list(ev) == [
        (100.0, "web-01", "GET /a?x=1"),
        (150.0, "dc-01", "logon raw"),
        (200.0, "web-02", "GET /b?y=2"),
    ]
    assert ev[-1] == (200.0, "web-02", "GET /b?y=2")
    assert ev[:2] == [(100.0, "web-01", "GET /a?x=1"), (150.0, "dc-01", "logon raw")]


def test_causal_links_large_hub_matches_pairwise_inference_and_stays_linear():
    from unittest import mock
    from voyager import memguard
    from voyager.analyzers.incident.temporal import links as t_links, model as t_model, principals

    resolver = principals.PrincipalResolver()
    nodes = {
        "n_anc": {"id": "n_anc", "typ": "ip", "label": "203.0.113.7"},
        "n_host": {"id": "n_host", "typ": "host", "label": "srv-01.corp.example.com"},
        "n_a1": {"id": "n_a1", "typ": "account", "label": "CORP\\alice", "principal": "corp\\alice"},
        "n_a2": {"id": "n_a2", "typ": "account", "label": "CORP\\bob", "principal": "corp\\bob"},
    }
    observations = [
        {"obs_id": "ANC", "kind": "anchor", "subject_typ": "ip", "subject_val": "203.0.113.7",
         "target_typ": "ip", "target_val": "203.0.113.7", "t0": 1000.0, "t1": 1000.0,
         "time_kind": "point", "outcome": "effect", "source": "web"},
        {"obs_id": "EXP_0", "kind": "exploit", "subject_typ": "ip", "subject_val": "203.0.113.7",
         "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": 1100.0, "t1": 1100.0,
         "time_kind": "point", "outcome": "effect", "source": "web"},
        # Out-of-order observation before anchor
        {"obs_id": "EARLY", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\bob",
         "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": 500.0, "t1": 500.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
        # Credential exposure with revocation
        {"obs_id": "CRED_BOB", "kind": "cred_exposed", "subject_typ": "host",
         "subject_val": "srv-01.corp.example.com", "target_typ": "account", "target_val": "CORP\\bob",
         "t0": 1200.0, "t1": 1200.0, "revoked_at": 1500.0, "revoked_kind": "password_reset",
         "time_kind": "valid_interval", "outcome": "effect", "source": "os"},
        {"obs_id": "REV_BOB", "kind": "revocation", "revocation_kind": "password_reset",
         "subject_typ": "account", "subject_val": "CORP\\bob",
         "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": 1500.0, "t1": 1500.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
    ]
    meta = {
        "ANC": {"from_nid": "n_anc", "to_nid": "n_anc"},
        "EXP_0": {"from_nid": "n_anc", "to_nid": "n_host"},
        "EARLY": {"from_nid": "n_a2", "to_nid": "n_host"},
        "CRED_BOB": {"from_nid": "n_host", "to_nid": "n_a2"},
        "REV_BOB": {"from_nid": "n_a2", "to_nid": "n_host"},
    }
    # Add 25 execution observations across alice & bob on srv-01 (25*25 = 625 > _SMALL_PAIR_LIMIT=64)
    for i in range(25):
        oid = f"EX_{i}"
        acct = "CORP\\alice" if i % 2 == 0 else "CORP\\bob"
        nid = "n_a1" if i % 2 == 0 else "n_a2"
        t = 1250.0 + i * 20.0
        observations.append({
            "obs_id": oid, "kind": "execution", "subject_typ": "account", "subject_val": acct,
            "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": t, "t1": t,
            "time_kind": "point", "outcome": "effect", "source": "win",
        })
        meta[oid] = {"from_nid": nid, "to_nid": "n_host"}

    comp = {"srv-01.corp.example.com": 1100.0}
    with mock.patch.object(t_links, "_SMALL_PAIR_LIMIT", 10**9):
        ref_links = t_links.causal_links(observations, meta, nodes, resolver, {}, "n_anc", "ANC")
        ref_model = t_model.build_temporal_model("ANC", observations, links=ref_links, compromised_hosts=comp)

    fast_links = t_links.causal_links(observations, meta, nodes, resolver, {}, "n_anc", "ANC")
    fast_model = t_model.build_temporal_model("ANC", observations, links=fast_links, compromised_hosts=comp)

    ref_statuses = {oid: h["status"] for oid, h in ref_model["inference"]["hypotheses"].items()}
    fast_statuses = {oid: h["status"] for oid, h in fast_model["inference"]["hypotheses"].items()}
    assert fast_statuses == ref_statuses
    assert len(fast_links) < len(ref_links)

    # Verify memguard.check() stops causal_links softly when tripped
    with mock.patch.object(memguard, "_measure_bytes", return_value=512 * 1048576):
        g = memguard.MemoryGuard(limit_mb=256, poll_s=60.0, inject_async=False)
        with g:
            try:
                t_links.causal_links(observations, meta, nodes, resolver, {}, "n_anc", "ANC")
                assert False, "Expected MemoryLimit"
            except memguard.MemoryLimit:
                pass


def test_claims_contradictions_store_once_and_grows_linearly():
    """Point 1: contradictions are stored once with full structured episode refs and referenced by id,
    so claims JSON bytes grow linearly from N to 2N (<2.5x) and legacy inline snapshots still resolve."""
    import json
    from voyager.analyzers.incident import behaviour, claims as cl
    from voyager.analyzers.incident.temporal import links as t_links, model as t_model, principals

    def _build_claims(n_obs: int) -> dict:
        resolver = principals.PrincipalResolver()
        t0 = 1764000000.0
        nodes = {
            "n_anc": {"id": "n_anc", "typ": "ip", "label": "203.0.113.42"},
            "n_h1": {"id": "n_h1", "typ": "host", "label": "srv-01.corp.example.com"},
            "n_a1": {"id": "n_a1", "typ": "account", "label": "CORP\\alice", "principal": "corp\\alice"},
        }
        obs = [
            {"obs_id": "ANC", "kind": "anchor", "subject_typ": "ip", "subject_val": "203.0.113.42",
             "target_typ": "ip", "target_val": "203.0.113.42", "t0": t0, "t1": t0,
             "time_kind": "point", "outcome": "effect", "source": "web"},
            {"obs_id": "EXP_0", "kind": "exploit", "subject_typ": "ip", "subject_val": "203.0.113.42",
             "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": t0 + 10.0, "t1": t0 + 10.0,
             "time_kind": "point", "outcome": "effect", "source": "web"},
        ]
        meta = {
            "ANC": {"from_nid": "n_anc", "to_nid": "n_anc"},
            "EXP_0": {"from_nid": "n_anc", "to_nid": "n_h1", "episodes": ["E1"]},
        }
        for i in range(n_obs):
            oid = f"EX_{i}"
            ti = t0 + 120.0 + i * 300.0
            obs.append({
                "obs_id": oid, "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\alice",
                "target_typ": "host", "target_val": "srv-01.corp.example.com", "t0": ti, "t1": ti,
                "time_kind": "point", "outcome": "effect", "seen": "ran", "source": "win",
                "summary": "Encoded PowerShell",
            })
            meta[oid] = {"from_nid": "n_a1", "to_nid": "n_h1", "episodes": [f"E{i + 2}"]}
        links = t_links.causal_links(obs, meta, nodes, resolver, {}, "n_anc", "ANC")
        ev_m = t_model.build_temporal_model("ANC", obs, links=links, compromised_hosts={"srv-01.corp.example.com": t0 + 10.0})
        beh = behaviour.build_behaviour_and_hypotheses(
            None, {}, {}, ev_m, {"compromised_hosts": {"srv-01.corp.example.com": t0 + 10.0}, "obs_entity_meta": meta},
        )
        return cl.build(ev_m, beh, meta, [])

    p_n = _build_claims(200)
    p_2n = _build_claims(400)
    b_n, b_2n = len(json.dumps(p_n)), len(json.dumps(p_2n))
    assert b_2n / b_n < 2.5, f"Expected linear byte growth, got {b_n} -> {b_2n} ({b_2n / b_n:.2f}x)"

    contras = p_2n.get("contradictions") or []
    assert contras and contras[0]["id"].startswith("X")
    assert len(contras[0]["episodes"]) >= 400
    assert "E399" not in contras[0]["text"]
    benign = next(c for c in p_2n["claims"] if c.get("oppose"))
    assert all(e.get("contradiction") == contras[0]["id"] and not e.get("reason") for e in benign["oppose"])
    xref_rows = list(cl.xref(p_2n["claims"], p_2n["witnesses"], (), contras))
    assert any(r[4] == "opposes" and r[-1] == contras[0]["text"] for r in xref_rows)

    # Legacy inline snapshot still resolves
    leg = list(cl.xref(
        [{"id": "C1", "kind": "verdict", "status": "against", "text": "Benign", "support": [],
          "oppose": [{"w": "W1", "role": "contradicts", "reason": "legacy inline"}],
          "contradictions": ["legacy stated"]}],
        [{"id": "W1", "obs": "O1", "source": "win", "t": 1764000000.0, "eps": ["E1"], "proof": "stored"}], (),
    ))
    assert any(r[-1] == "legacy inline" for r in leg)
    assert any(r[-1] == "legacy stated" for r in leg)


def test_immutable_hop_cells_linear_storage_and_a2_identity(tmp_path):
    """Point 2: immutable _HopCell path sharing keeps Dijkstra & persistence O(N), preserves exact paths
    even when a recurring node improves after its successor was accepted (audit A2), and reads legacy rows."""
    import json
    from voyager.analyzers.incident.temporal import links as t_links, model as t_model, persist as t_persist, principals

    # Part A: 150-node chain persists O(N) cells, not O(N^2) copied hops, and reloads full paths identically
    resolver = principals.PrincipalResolver()
    n = 150
    nodes = {
        "n_anc": {"id": "n_anc", "typ": "ip", "label": "203.0.113.55"},
        "n_a1": {"id": "n_a1", "typ": "account", "label": "CORP\\svc", "principal": "corp\\svc"},
    }
    for i in range(n):
        nodes[f"n_h{i}"] = {"id": f"n_h{i}", "typ": "host", "label": f"node-{i:03d}.corp.example.com"}
    obs = [
        {"obs_id": "ANC", "kind": "anchor", "subject_typ": "ip", "subject_val": "203.0.113.55",
         "target_typ": "ip", "target_val": "203.0.113.55", "t0": 1000.0, "t1": 1000.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
        {"obs_id": "EXP_0", "kind": "exploit", "subject_typ": "ip", "subject_val": "203.0.113.55",
         "target_typ": "host", "target_val": "node-000.corp.example.com", "t0": 1100.0, "t1": 1100.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
    ]
    meta = {"ANC": {"from_nid": "n_anc", "to_nid": "n_anc"}, "EXP_0": {"from_nid": "n_anc", "to_nid": "n_h0"}}
    for i in range(n):
        oid = f"CH_{i}"
        t = 1200.0 + i * 20.0
        obs.append({
            "obs_id": oid, "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\svc",
            "target_typ": "host", "target_val": f"node-{i:03d}.corp.example.com", "t0": t, "t1": t,
            "time_kind": "point", "outcome": "effect", "source": "win",
        })
        meta[oid] = {"from_nid": "n_a1", "to_nid": f"n_h{i}"}
    links = t_links.causal_links(obs, meta, nodes, resolver, {}, "n_anc", "ANC")
    m = t_model.build_temporal_model("ANC", obs, links=links, compromised_hosts={"node-000.corp.example.com": 1100.0})
    assert not any(isinstance(h.get("hops"), list) and len(h["hops"]) > 1 for h in m["inference"]["hypotheses"].values())

    db = tmp_path / "cells.db"
    con = sqlite3.connect(db)
    t_persist.evidence_schema(con)
    with con:
        t_persist.write_evidence(con, m)
        legacy_hops = [{"from_obs": "EXP_0", "to_obs": "LEG_1", "edge_kind": "enables", "t0": 1200.0}]
        con.execute(
            "INSERT INTO ev_hypothesis VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("ANC->LEG_1", "ANC", "LEG_1", "confirmed", "shown by the logs", 1, json.dumps(legacy_hops), "", 0),
        )
    cell_count = con.execute("SELECT count(*) FROM ev_hop_cell").fetchone()[0]
    con.close()
    assert cell_count <= len(obs)

    ro = t_persist.read_evidence_ro(db)
    assert ro is not None
    orig_last = list(m["inference"]["hypotheses"][f"CH_{n - 1}"]["hops"])
    ro_last = list(ro["hypotheses"][f"CH_{n - 1}"]["hops"])
    assert len(ro_last) == m["inference"]["hypotheses"][f"CH_{n - 1}"]["hop_count"]
    assert ro_last == orig_last
    assert ro["hypotheses"]["LEG_1"]["hops"] == legacy_hops

    # Part B (Audit A2): recurring node R improves (better rank at same arrival t) AFTER successor S was accepted;
    # S must keep hop_count == len(S["hops"]) == len(list(S["hops"])) both live and after reload.
    obs_a2 = [
        {"obs_id": "ANC", "kind": "anchor", "subject_typ": "ip", "subject_val": "203.0.113.1",
         "target_typ": "ip", "target_val": "203.0.113.1", "t0": 100.0, "t1": 100.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
        {"obs_id": "P", "kind": "logon", "subject_typ": "account", "subject_val": "CORP\\a",
         "target_typ": "host", "target_val": "h1", "t0": 110.0, "t1": 110.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
        {"obs_id": "E1", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\a",
         "target_typ": "host", "target_val": "h1", "t0": 120.0, "t1": 120.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
        {"obs_id": "E2", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\a",
         "target_typ": "host", "target_val": "h1", "t0": 130.0, "t1": 130.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
        {"obs_id": "R", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\a",
         "target_typ": "host", "target_val": "h1", "t0": 150.0, "t1": 150.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
        {"obs_id": "S", "kind": "execution", "subject_typ": "account", "subject_val": "CORP\\a",
         "target_typ": "host", "target_val": "h1", "t0": 160.0, "t1": 160.0, "time_kind": "point",
         "outcome": "effect", "source": "win"},
    ]
    links_a2 = [
        {"link_id": "L1", "from_obs": "ANC", "to_obs": "P", "edge_kind": "enables", "scope_kind": "credential",
         "shared_entity": "account:corp\\a", "anchor_entry": True},
        {"link_id": "L2", "from_obs": "P", "to_obs": "R", "edge_kind": "precedes", "scope_kind": "credential",
         "shared_entity": "account:corp\\a"},
        {"link_id": "L3", "from_obs": "P", "to_obs": "E1", "edge_kind": "enables", "scope_kind": "credential",
         "shared_entity": "account:corp\\a"},
        {"link_id": "L4", "from_obs": "E1", "to_obs": "E2", "edge_kind": "enables", "scope_kind": "credential",
         "shared_entity": "account:corp\\a"},
        {"link_id": "L5", "from_obs": "E2", "to_obs": "R", "edge_kind": "enables", "scope_kind": "credential",
         "shared_entity": "account:corp\\a"},
        {"link_id": "L6", "from_obs": "R", "to_obs": "S", "edge_kind": "enables", "scope_kind": "credential",
         "shared_entity": "account:corp\\a"},
    ]
    m_a2 = t_model.build_temporal_model("ANC", obs_a2, links=links_a2)
    hs = m_a2["inference"]["hypotheses"]["S"]
    assert hs["hop_count"] == len(hs["hops"]) == len(list(hs["hops"]))
    db2 = tmp_path / "a2.db"
    con2 = sqlite3.connect(db2)
    t_persist.evidence_schema(con2)
    with con2:
        t_persist.write_evidence(con2, m_a2)
    con2.close()
    ro2 = t_persist.read_evidence_ro(db2)
    hs_ro = ro2["hypotheses"]["S"]
    assert hs_ro["hop_count"] == len(hs_ro["hops"]) == len(list(hs_ro["hops"]))
    assert list(hs_ro["hops"]) == list(hs["hops"])


def test_witnessed_adjacency_dedups_shared_cells_and_legacy_list_no_nameerror():
    """Bug fix in behaviour/effects.py: witnessed_adjacency must add (u_id, v_id, ek) to adj_pairs
    inside _apply_hop (so shared links across distinct cells are never duplicated) and must not
    reference unbound u_id/v_id/ek in the legacy list branch."""
    from voyager.analyzers.incident import temporal
    from voyager.analyzers.incident.behaviour import effects
    from voyager.analyzers.incident.temporal.model import _HopCell, _LazyHops

    obs = [
        {"obs_id": "A", "kind": "logon", "subject_typ": "account", "subject_val": "jdoe",
         "target_typ": "host", "target_val": "h1", "t0": 100.0, "t1": 100.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
        {"obs_id": "B", "kind": "execution", "subject_typ": "account", "subject_val": "jdoe",
         "target_typ": "host", "target_val": "h1", "t0": 120.0, "t1": 120.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
        {"obs_id": "C", "kind": "execution", "subject_typ": "account", "subject_val": "jdoe",
         "target_typ": "host", "target_val": "h1", "t0": 130.0, "t1": 130.0,
         "time_kind": "point", "outcome": "effect", "source": "win"},
    ]
    obs_by_id = {o["obs_id"]: o for o in obs}
    hop_ctx = temporal.build_hop_context(obs)

    # Part A: same hop (A -> B, enables) present in two distinct _HopCell objects (not in ev_model links)
    hop_ab = {"from_obs": "A", "to_obs": "B", "edge_kind": "enables", "scope_kind": "credential",
              "shared_entity": "account:jdoe", "t0": 100.0}
    hop_bc = {"from_obs": "B", "to_obs": "C", "edge_kind": "enables", "scope_kind": "credential",
              "shared_entity": "account:jdoe", "t0": 120.0}
    cell1 = _HopCell(hop_ab, None)
    cell2 = _HopCell(hop_bc, _HopCell(dict(hop_ab), None))
    hyps = {
        "B": {"status": "confirmed", "hops": _LazyHops(cell1)},
        "C": {"status": "confirmed", "hops": _LazyHops(cell2)},
    }
    adj, arrivals = effects.witnessed_adjacency({"links": []}, obs_by_id, hop_ctx, hyps)
    ab_edges = [lk for lk in adj.get("A", []) if lk.get("to_obs") == "B"]
    assert len(ab_edges) == 1, f"Expected 1 deduplicated A->B edge, got {len(ab_edges)}"
    assert arrivals[("A", "B")] == 120.0

    # Part B: legacy plain-list hops with empty ev_model["links"] must not raise NameError
    hyps_legacy = {"B": {"status": "confirmed", "hops": [hop_ab]}}
    adj_leg, arr_leg = effects.witnessed_adjacency({"links": []}, obs_by_id, hop_ctx, hyps_legacy)
    assert len([lk for lk in adj_leg.get("A", []) if lk.get("to_obs") == "B"]) == 1
    assert arr_leg[("A", "B")] == 120.0


def test_command_correlation_linear_storage_and_shared_context_pool():
    """Command correlation must store context references once in a shared pool (O(G + R)) rather than
    allocating G * R per-group dicts, while preserving exact matches, counts, and assessment."""
    import json
    from voyager.analyzers.incident import command_assessment as ca, command_correlation as cc
    from voyager.analyzers.incident.command_spool import compact

    def _run(n_groups: int, n_records: int) -> int:
        base_t = 1764000000.0
        hosts = ["srv-01.corp.example.com", "srv-02.corp.example.com"]
        groups = []
        for i in range(n_groups):
            t = base_t + i * 10.0
            h = hosts[i % 2]
            dst = hosts[(i + 1) % 2]
            groups.append({
                "group_id": f"G{i:04d}", "host": h, "destination": dst,
                "caller": "corp\\alice", "supplied_identities": ["corp\\alice"],
                "linked": True, "attempts": 1, "process_instances": 1,
                "suspicious_variants": 0, "scan_incomplete": False,
                "first_t": t, "last_t": t + 1.0,
                "variants": [{
                    "variant_id": f"V{i:04d}", "linked": True,
                    "caller": "corp\\alice", "supplied_identity": "corp\\alice", "destination": dst,
                    "command_masked": f"powershell.exe -File C:\\job_{i % 5}.ps1",
                    "instances": [{"instance_id": f"I{i:04d}", "event_t": t, "launch_t": t, "how": "confirmed"}],
                }],
            })
        out_eps = [
            {"id": f"E{j + 1}", "source": "win · security", "t": base_t + j * 2.0, "t1": base_t + j * 2.0 + 1.0,
             "hosts": [hosts[j % 2]], "ents": [("account", "corp\\alice"), ("host", hosts[j % 2])],
             "drivers": [], "events": []}
            for j in range(n_records)
        ]
        ce = {"groups": groups}
        corrs = cc.correlate_command_evidence(ce, out_eps=out_eps)
        ca.assess_command_evidence(ce, corrs)
        assert ce["groups"][0]["assessment"]["context_reference_count"] == n_records
        assert len(ce["groups"][0]["correlation"]["context_references"]) == n_records
        compact(ce)
        assert "context_refs" in ce and "context_postings" in ce
        return len(json.dumps(ce))

    b_small = _run(50, 200)
    b_large = _run(100, 400)
    # 2x G and 2x R would be ~4x under O(G * R); under O(G + R) it must be < 2.5x
    assert b_large / b_small < 2.5, f"Expected linear O(G+R) growth, got {b_small} -> {b_large} ({b_large / b_small:.2f}x)"


def _cmd_group(gid, **kw):
    v = {"variant_id": "V" + gid, "linked": True, "caller": kw.get("caller", ""),
         "supplied_identity": kw.get("supplied", ""), "destination": kw.get("dest", ""),
         "command_masked": kw.get("command", ""),
         "instances": [{"instance_id": "I" + gid, "event_t": 100.0, "launch_t": 100.0, "how": "confirmed"}]}
    return {"group_id": gid, "host": kw.get("host", "ws1"), "destination": kw.get("dest", ""), "linked": True,
            "caller": kw.get("caller", ""), "supplied_identities": [kw.get("supplied", "")], "attempts": 1,
            "process_instances": 1, "suspicious_variants": 0, "scan_incomplete": False, "first_t": 100.0,
            "last_t": 100.0, "variants": [v]}


def _js_matches(ce, g):
    """The dock's own resolver, cut from its source and run under Node."""
    import json
    import shutil
    import subprocess
    from pathlib import Path

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    src = (Path(__file__).resolve().parents[1] / "app/static/js/workspace/dock-creds.js").read_text(encoding="utf-8")
    body = src[src.index("const resolveMatches = () => {"):src.index("const matches = resolveMatches();")]
    code = (f"const ce = {json.dumps(ce)}; const g = {json.dumps(g)}; const corr = g.correlation;\n{body}\n"
            "console.log(JSON.stringify(resolveMatches()));")
    return json.loads(subprocess.run([node, "-"], input=code, capture_output=True, text=True, check=True,
                                     encoding="utf-8").stdout)


def test_postings_survive_values_masked_to_the_same_text():
    """#300: two values that mask to one label keep their own records, in Python and in the dock."""
    from voyager import cred_seeds
    from voyager.analyzers.incident import command_assessment as ca, command_correlation as cc
    from voyager.analyzers.incident.command_spool import compact
    groups = [_cmd_group("G1", command="tool http://a.example.com/one"),
              _cmd_group("G2", command="tool http://a.example.com/two")]
    http = {"items": [{"id": "R0", "url": "http://a.example.com/one"}, {"id": "R1", "url": "http://a.example.com/two"}]}
    ce = {"groups": groups}
    ca.assess_command_evidence(ce, cc.correlate_command_evidence(ce, http_analysis=http))
    compact(ce)
    ce = cred_seeds.mask_data(ce, lambda s: s.replace("/one", "/****").replace("/two", "/****"))
    for g, ref in zip(ce["groups"], ("R0", "R1")):
        assert [m["ref_id"] for m in cc.resolve_matches(ce, g)] == [ref]
        assert [m["ref_id"] for m in _js_matches(ce, g)] == [ref]


def test_first_row_of_a_logical_record_decides():
    """#301: an earlier context row of the same (source, ref) keeps the record a context reference, listed once."""
    from voyager.analyzers.incident import command_assessment as ca, command_correlation as cc
    from voyager.analyzers.incident.command_spool import compact

    def run(rows):
        idx_rows = list(rows)
        real = cc._temporal_records
        cc._temporal_records = lambda _m: iter(idx_rows)
        try:
            ce = {"groups": [_cmd_group("G1", caller="alice", supplied="svc", dest="srv1")]}
            ca.assess_command_evidence(ce, cc.correlate_command_evidence(ce))
        finally:
            cc._temporal_records = real
        live = list(ce["groups"][0]["correlation"]["matches"])
        compact(ce)
        g = ce["groups"][0]
        assert cc.resolve_matches(ce, g) == live
        assert _js_matches(ce, g) == live
        return [(m["ref_id"], m["relation_kind"]) for m in live], g["correlation"]["context_reference_count"]

    ctx = ({("account", "alice")}, {"ref_id": "R", "source": "s", "title": "s", "relation_kind": "context_reference",
                                   "occurrences": [(90.0, 90.0, 1)]})
    eff = ({("account", "svc")}, {"ref_id": "R", "source": "s", "title": "s", "relation_kind": "observed_effect",
                                 "hosts": ["srv1"], "accounts": ["svc"], "occurrences": [(100.0, 100.0, 1)]})
    assert run([ctx, eff]) == ([("R", "context_reference")], 1)
    assert run([eff]) == ([("R", "observed_effect")], 0)


def test_evidence_is_read_from_one_generation_and_fails_closed(tmp_path, monkeypatch):
    """#304: a report saved while the evidence is read never mixes in; a missing cell is no evidence."""
    import sqlite3
    from voyager.analyzers.incident.temporal import persist
    from voyager.analyzers.incident.temporal.model import _HopCell, _LazyHops

    def save(db, reason):
        cell = _HopCell({"from_obs": "A", "to_obs": "B", "reason": reason}, None)
        con = sqlite3.connect(db)
        con.executescript(persist.EV_SCHEMA if hasattr(persist, "EV_SCHEMA") else persist._SCHEMA)
        persist.write_evidence(con, {"observations": [], "links": [], "inference": {"hypotheses": {
            "B": {"hyp_id": "A->B", "anchor_id": "A", "target_id": "B", "status": "confirmed", "hop_count": 1,
                  "hops": _LazyHops(cell), "status_text": reason}}}})
        con.commit()
        con.close()
    db = tmp_path / "mapper.db"
    save(db, "old")
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.close()
    real, done = persist._HopCell, []

    def cell_then_save(hop, prev):
        if not done:
            done.append(1)
            monkeypatch.setattr(persist, "_HopCell", real)
            save(db, "new")
        return real(hop, prev)
    monkeypatch.setattr(persist, "_HopCell", cell_then_save)
    h = persist.read_evidence_ro(db)["hypotheses"]["B"]
    assert done and (h["status_text"], h["hops"][0]["reason"]) == ("old", "old")
    con = sqlite3.connect(db)
    con.execute("DELETE FROM ev_hop_cell")
    con.commit()
    con.close()
    assert persist.read_evidence_ro(db) is None


def test_compaction_counts_the_hop_cells():
    import sqlite3
    from voyager.storage_compact import parity
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE ev_hop_cell (cell_id INTEGER)")
    con.execute("INSERT INTO ev_hop_cell VALUES (1)")
    assert parity._invariant_counts(con, {"ev_hop_cell"}) == {"ev_hop_cell": 1}
