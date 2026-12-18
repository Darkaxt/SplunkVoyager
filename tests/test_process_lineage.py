"""Focused RED/GREEN tests for Stage C1: inline process linkage projection, selective
process lineage reconstruction, C2 missing-evidence interface, Stage B wiring, and UI export."""
from contextlib import closing
import json
import sqlite3
from pathlib import Path

from voyager import mapper_drop, mapper_store, process_linkage
from voyager.analyzers.actions import ANALYZER as ACTIONS
from voyager.analyzers.incident import (
    command_assessment,
    command_correlation,
    pages,
    process_lineage,
)
from voyager.families.windows import Windows


def _win_4688(computer, new_pid, creator_pid, proc, parent_proc, cmd, t, ref="r1"):
    raw = (
        f"EventCode=4688 ComputerName={computer} "
        f"NewProcessId={new_pid} ProcessId={creator_pid} "
        f"NewProcessName={proc} ParentProcessName={parent_proc} "
        f"ProcessCommandLine=\"{cmd}\""
    )
    return {
        "_time": str(t),
        "_raw": raw,
        "index": "idx_win",
        "sourcetype": "win:security",
        "host": computer,
        "_cd": ref,
    }


def _sysmon_1(computer, pid, ppid, guid, pguid, img, pimg, cmd, t, ref="s1"):
    raw = (
        f"EventCode=1 Channel=Microsoft-Windows-Sysmon/Operational "
        f"ComputerName={computer} ProcessId={pid} ParentProcessId={ppid} "
        f"ProcessGuid={guid} ParentProcessGuid={pguid} "
        f"Image={img} ParentImage={pimg} CommandLine=\"{cmd}\""
    )
    return {
        "_time": str(t),
        "_raw": raw,
        "index": "idx_sysmon",
        "sourcetype": "win:sysmon",
        "host": computer,
        "_cd": ref,
    }


def _sysmon_5(computer, pid, guid, img, t, ref="s5"):
    raw = (
        f"EventCode=5 Channel=Microsoft-Windows-Sysmon/Operational "
        f"ComputerName={computer} ProcessId={pid} ProcessGuid={guid} Image={img}"
    )
    return {
        "_time": str(t),
        "_raw": raw,
        "index": "idx_sysmon",
        "sourcetype": "win:sysmon",
        "host": computer,
        "_cd": ref,
    }


def test_windows_family_extracts_sysmon_parent_pid_and_guids():
    fam = Windows()
    ev = _sysmon_1(
        "wkst01.example.test", "4200", "1100",
        "{11111111-1111-1111-1111-111111111111}",
        "{00000000-0000-0000-0000-000000000001}",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\explorer.exe",
        "cmd.exe /c whoami",
        1700000100.0,
    )
    from voyager.sources.shape import fields
    pairs = fields(ev["_raw"], "kv")
    parsed, _, _ = fam.parse(ev["_raw"], "kv", pairs)
    assert parsed["process_id"] == "4200"
    assert parsed["parent_process_id"] == "1100"
    assert parsed["process_guid"] == "{11111111-1111-1111-1111-111111111111}"
    assert parsed["parent_process_guid"] == "{00000000-0000-0000-0000-000000000001}"


def test_inline_linkage_commit_rollback_overlap_drop_and_legacy_actions_preserved(tmp_path):
    cdir = tmp_path / "case1"
    cdir.mkdir()
    folder = cdir / "seeds" / "s1" / "raw" / "idx_win__win_security"
    folder.mkdir(parents=True)

    # Legacy Actions selection_version must not be bumped
    assert ACTIONS.selection_version == 2

    ev1 = _win_4688(
        "app01.example.test", "0x1000", "0x200",
        r"C:\Windows\System32\powershell.exe", r"C:\Windows\System32\services.exe",
        "powershell.exe -NoProfile -Command Get-Date", 1700000100.0, ref="ref-1",
    )
    ev2 = _sysmon_1(
        "app01.example.test", "4096", "512",
        "{aaaaaaaa-1111-2222-3333-444444444444}",
        "{bbbbbbbb-1111-2222-3333-444444444444}",
        r"C:\Windows\System32\powershell.exe", r"C:\Windows\System32\services.exe",
        "powershell.exe -NoProfile -Command Get-Date", 1700000100.0, ref="ref-2",
    )

    with closing(mapper_store.RawSink(cdir, folder, {"index": "idx_win", "sourcetype": "win:security"})) as w:
        w.begin({"n": 1, "earliest": 1700000000.0, "latest": 1700000600.0})
        w.on_rows([ev1, ev2])
        w.commit({"n": 1, "earliest": 1700000000.0, "latest": 1700000600.0}, 2)

        # Overlapping window with same event must not double-count proc_link
        w.begin({"n": 2, "earliest": 1700000000.0, "latest": 1700000600.0})
        w.on_rows([ev1])
        w.commit({"n": 2, "earliest": 1700000000.0, "latest": 1700000600.0}, 1)

        # Rollback test: uncommitted window must not leave proc_link or proc_link_win rows
        w.begin({"n": 3, "earliest": 1700000600.0, "latest": 1700001200.0})
        w.on_rows([_win_4688("app01.example.test", "0x2000", "0x1000", "cmd.exe", "powershell.exe", "cmd /c dir", 1700000700.0, ref="ref-rb")])
        w.abort({"n": 3, "earliest": 1700000600.0, "latest": 1700001200.0})
        empty = {"n": 4, "earliest": 1700001200.0, "latest": 1700001800.0}
        w.begin(empty)
        w.commit(empty, 0)

    con = sqlite3.connect(cdir / "mapper.db")
    try:
        # Actions body must NOT have parent fields added (replay identity preserved)
        bodies = [json.loads(b) for (b,) in con.execute("SELECT body FROM an_obs WHERE analyzer='actions'")]
        assert len(bodies) >= 2
        for body in bodies:
            assert "parent_process_id" not in body.get("fields", {})
            assert "process_guid" not in body.get("fields", {})

        # proc_link has 2 distinct records (no double-count, no rolled-back ref-rb)
        links = con.execute("SELECT action, pid, ppid, pguid, ppguid FROM proc_link ORDER BY action").fetchall()
        assert len(links) == 2
        assert links[0] == ("1", "4096", "512", "aaaaaaaa-1111-2222-3333-444444444444", "bbbbbbbb-1111-2222-3333-444444444444")
        assert links[1] == ("4688", "4096", "512", "", "")

        # proc_link_win has windows 1 and 2, not 3
        wins = [r[0] for r in con.execute("SELECT n FROM proc_link_win ORDER BY n").fetchall()]
        assert wins == [1, 2, 4]
        assert con.execute("SELECT seen, linked FROM proc_link_win WHERE n=4").fetchone() == (0, 0)
    finally:
        con.close()

    # Drop removes proc_link and proc_link_win cleanly
    mapper_drop.drop(cdir, "seeds/s1")
    con = sqlite3.connect(cdir / "mapper.db")
    try:
        assert con.execute("SELECT count(*) FROM proc_link").fetchone()[0] == 0
        assert con.execute("SELECT count(*) FROM proc_link_win").fetchone()[0] == 0
    finally:
        con.close()


def test_historical_window_vs_measured_empty_window_and_c2_interface(tmp_path):
    cdir = tmp_path / "case_hist"
    cdir.mkdir()
    db = cdir / "mapper.db"
    con = sqlite3.connect(db)
    con.executescript(mapper_store.SCHEMA)
    con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
    con.execute("INSERT INTO pull_window VALUES ('seeds/s1/raw/idx__st', 1, 1700000000.0, 1700003600.0, 10, '2026-12-18')")
    con.execute("INSERT INTO pull_window VALUES ('seeds/s1/raw/idx__st', 2, 1700003600.0, 1700007200.0, 5, '2026-12-18')")
    process_linkage.open(con)
    # Window 2 is newly measured empty; Window 1 has NO proc_link_win receipt (historical)
    process_linkage.record_window(con, "seeds/s1/raw/idx__st", 2, 1700003600.0, 1700007200.0, 0, 0)
    con.commit()
    con.close()

    cov = process_linkage.linkage_coverage(cdir)
    assert cov["historical_unmeasured_windows"] == 1
    assert cov["measured_empty_windows"] == 1
    assert cov["measured_with_links_windows"] == 0

    ce = {
        "groups": [
            {
                "group_id": "CG-hist",
                "executable": "powershell.exe",
                "host": "srv01.example.test",
                "caller": "svc_app",
                "linked": True,
                "attempts": 5,
                "process_instances": 1,
                "distinct_commands": 1,
                "first_t": 1700001000.0,
                "last_t": 1700001000.0,
                "variants": [
                    {
                        "variant_id": "CV-1",
                        "command_masked": "powershell.exe -c whoami",
                        "linked": True,
                        "attempts": 5,
                        "suspicious_reasons": [],
                        "instances": [
                            {"instance_id": "CI-1", "host": "srv01.example.test", "pid": "4444", "launch_t": 1700001000.0, "source": "idx · win:security", "is_launch": True}
                        ],
                    }
                ],
            }
        ],
        "explicit_links": [],
    }
    res = process_lineage.reconstruct_process_lineage(cdir, ce)
    assert res["c2_requests"], "Expected C2 request for missing historical parent evidence"
    req = res["c2_requests"][0]
    assert req["origin"] == "srv01.example.test"
    assert req["instance_id"] == "CI-1"
    assert req["linked"] is True
    assert req["reason"] == "historical_window_without_linkage_receipt"
    assert req["bounds"]["earliest"] <= 1700001000.0 <= req["bounds"]["latest"]


def test_c1_ancestry_descendants_pid_reuse_rejection_and_b_wiring(tmp_path):
    cdir = tmp_path / "case_c1"
    cdir.mkdir()
    folder = cdir / "seeds" / "s1" / "raw" / "idx_sysmon__win_sysmon"
    folder.mkdir(parents=True)

    # Parent services.exe (500) -> child cmd.exe (1500) -> grandchild whoami.exe (2500)
    # Plus PID reuse ambiguity on host wkst02: two unclosed starts for PID 900 without GUID
    ev_parent = _sysmon_1(
        "wkst01.example.test", "500", "4",
        "{00000000-0000-0000-0000-000000000500}", "{00000000-0000-0000-0000-000000000004}",
        r"C:\Windows\System32\services.exe", r"C:\Windows\System32\wininit.exe",
        "services.exe", 1700000010.0, ref="s-p",
    )
    ev_child = _sysmon_1(
        "wkst01.example.test", "1500", "500",
        "{00000000-0000-0000-0000-000000001500}", "{00000000-0000-0000-0000-000000000500}",
        r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe",
        "cmd.exe /c whoami", 1700000100.0, ref="s-c",
    )
    ev_grand = _sysmon_1(
        "wkst01.example.test", "2500", "1500",
        "{00000000-0000-0000-0000-000000002500}", "{00000000-0000-0000-0000-000000001500}",
        r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\cmd.exe",
        "whoami.exe /all", 1700000105.0, ref="s-g",
    )
    # Ambiguous PID reuse (4688 without GUIDs, two starts for PID 900 at same timestamp precision)
    ev_amb1 = _win_4688("wkst02.example.test", "900", "100", "worker.exe", "init.exe", "worker.exe 1", 1700000050.0, ref="a1")
    ev_amb2 = _win_4688("wkst02.example.test", "900", "101", "worker.exe", "init.exe", "worker.exe 2", 1700000050.0, ref="a2")
    ev_amb_c = _win_4688("wkst02.example.test", "901", "900", "c.exe", "worker.exe", "c.exe", 1700000080.0, ref="a3")

    with closing(mapper_store.RawSink(cdir, folder, {"index": "idx_sysmon", "sourcetype": "win:sysmon"})) as w:
        w.begin({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0})
        w.on_rows([ev_parent, ev_child, ev_grand, ev_amb1, ev_amb2, ev_amb_c])
        w.commit({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0}, 6)

    ce = {
        "groups": [
            {
                "group_id": "CG-ok",
                "executable": "cmd.exe",
                "host": "wkst01.example.test",
                "caller": "alice",
                "linked": False,
                "executions": 1,
                "process_instances": 1,
                "distinct_commands": 1,
                "periodicity": "periodic",
                "first_t": 1700000100.0,
                "last_t": 1700000100.0,
                "variants": [{
                    "variant_id": "CV-ok",
                    "command_masked": "cmd.exe /c whoami",
                    "linked": False,
                    "executions": 1,
                    "suspicious_reasons": [],
                    "instances": [{"instance_id": "CI-ok", "host": "wkst01.example.test", "pid": "1500", "launch_t": 1700000100.0}],
                }],
            },
            {
                "group_id": "CG-amb",
                "executable": "c.exe",
                "host": "wkst02.example.test",
                "caller": "bob",
                "linked": False,
                "executions": 1,
                "process_instances": 1,
                "distinct_commands": 1,
                "periodicity": "unknown",
                "first_t": 1700000080.0,
                "last_t": 1700000080.0,
                "variants": [{
                    "variant_id": "CV-amb",
                    "command_masked": "c.exe",
                    "linked": False,
                    "executions": 1,
                    "suspicious_reasons": [],
                    "instances": [{"instance_id": "CI-amb", "host": "wkst02.example.test", "pid": "901", "launch_t": 1700000080.0}],
                }],
            },
        ],
        "explicit_links": [],
    }

    lineage = process_lineage.reconstruct_process_lineage(cdir, ce)
    pctx = lineage["process_context"]

    # CG-ok has qualified parent (services.exe) and descendant (whoami.exe)
    assert pctx["CG-ok"]["parent_known"] is True
    assert pctx["CG-ok"]["descendants_known"] is True
    assert any("services.exe" in p["proc"].lower() for p in pctx["CG-ok"]["qualified_parents"])
    assert any("whoami.exe" in d["proc"].lower() for d in pctx["CG-ok"]["qualified_descendants"])

    # CG-amb rejects ambiguous PID reuse
    assert pctx["CG-amb"]["parent_known"] is False
    assert pctx["CG-amb"]["ambiguous_edges"] >= 1

    # Stage B wiring via process_context before assessment
    corrs = command_correlation.correlate_command_evidence(ce, process_context=pctx)
    summary = command_assessment.assess_command_evidence(ce, corrs)
    assert ce["groups"][0]["assessment"]["parent_known"] is True
    assert ce["groups"][1]["assessment"]["parent_known"] is False
    assert summary["parent_unknown_groups"] == 1
    assert "descendant" in ce["groups"][0]["assessment"]["observed_impact"]["summary"]


def test_workspace_ui_lineage_module_wired_in_ws_js():
    assert "dock-lineage" in pages.WS_JS
    js_path = Path(__file__).resolve().parents[1] / "app/static/js/workspace/dock-lineage.js"
    assert js_path.read_text(encoding="utf8").split('"use strict";\n', 1)[1] in pages.workspace_js()


def test_resolve_node_and_parent_strict_rejections(tmp_path):
    cdir = tmp_path / "case_strict"
    cdir.mkdir()
    folder = cdir / "seeds" / "s1" / "raw" / "idx_sysmon__win_sysmon"
    folder.mkdir(parents=True)

    # 1) Ended PID: starts at 100, ends at 120; query at 130 must be rejected
    ev_s1 = _sysmon_1(
        "wkst1.example.test", "1001", "500",
        "{11111111-aaaa-bbbb-cccc-000000000001}", "{11111111-aaaa-bbbb-cccc-000000000500}",
        r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe",
        "cmd.exe /c echo 1", 1700000100.0, ref="s1",
    )
    ev_e1 = _sysmon_5(
        "wkst1.example.test", "1001", "{11111111-aaaa-bbbb-cccc-000000000001}",
        r"C:\Windows\System32\cmd.exe", 1700000120.0, ref="e1",
    )
    # 2) Future launch: starts at 200.5; query at 200.0 must be rejected (no future grace)
    ev_fut = _win_4688(
        "wkst1.example.test", "2002", "500",
        r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe",
        "cmd.exe /c echo 2", 1700000200.5, ref="f1",
    )
    # 3) Conflicting ppguid must NOT fall through to coincidental PID 500
    ev_p500 = _sysmon_1(
        "wkst1.example.test", "500", "4",
        "{11111111-aaaa-bbbb-cccc-000000000500}", "{11111111-aaaa-bbbb-cccc-000000000004}",
        r"C:\Windows\System32\services.exe", r"C:\Windows\System32\wininit.exe",
        "services.exe", 1700000010.0, ref="p500",
    )
    ev_bad_ppguid = _sysmon_1(
        "wkst1.example.test", "3003", "500",
        "{11111111-aaaa-bbbb-cccc-000000003003}", "{99999999-aaaa-bbbb-cccc-000000000500}",
        r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe",
        "cmd.exe /c bad", 1700000150.0, ref="bp1",
    )
    # 4) Zero GUID must be rejected
    ev_zero = _sysmon_1(
        "wkst1.example.test", "4004", "500",
        "{00000000-0000-0000-0000-000000000000}", "{00000000-0000-0000-0000-000000000000}",
        r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe",
        "cmd.exe /c zero", 1700000160.0, ref="z1",
    )

    with closing(mapper_store.RawSink(cdir, folder, {"index": "idx_sysmon", "sourcetype": "win:sysmon"})) as w:
        w.begin({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0})
        w.on_rows([ev_p500, ev_s1, ev_e1, ev_fut, ev_bad_ppguid, ev_zero])
        w.commit({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0}, 6)

    idx = process_lineage._load_retained_index(cdir)
    # Already ended -> rejected
    node, reason = process_lineage._resolve_node(idx, "wkst1.example.test", "1001", 1700000130.0)
    assert node is None and reason != "exact_guid"
    # Future launch -> rejected
    node, reason = process_lineage._resolve_node(idx, "wkst1.example.test", "2002", 1700000200.0)
    assert node is None
    # Undated query -> rejected even if single PID
    node, reason = process_lineage._resolve_node(idx, "wkst1.example.test", "2002", None)
    assert node is None
    # Matching live PID without supplying GUID must NOT claim exact_guid
    node, qual = process_lineage._resolve_node(idx, "wkst1.example.test", "1001", 1700000110.0)
    assert node is not None and qual != "exact_guid"
    # Incompatible image -> rejected
    node, reason = process_lineage._resolve_node(idx, "wkst1.example.test", "1001", 1700000110.0, expected_proc="notepad.exe")
    assert node is None
    # Conflicting ppguid must NOT fall through to PID 500
    bad_node, _ = process_lineage._resolve_node(idx, "wkst1.example.test", "3003", 1700000150.0)
    assert bad_node is not None
    parent, preason = process_lineage._resolve_parent(idx, bad_node)
    assert parent is None
    # Zero GUID must NOT be indexed as a valid GUID
    assert idx.guid("wkst1.example.test", "00000000-0000-0000-0000-000000000000") == (None, False)
    idx.close()


def test_multihop_descendants_pid_reuse_isolation_and_no_16_hop_cap(tmp_path):
    cdir = tmp_path / "case_deep"
    cdir.mkdir()
    folder = cdir / "seeds" / "s1" / "raw" / "idx_win__win_security"
    folder.mkdir(parents=True)

    # 20-hop linear chain: PID 100 -> 101 -> ... -> 120 (no silent 16-hop cap!)
    # Plus PID reuse: PID 100 ends at 1700000050 and is reused at 1700000100; child 999 spawns at 1700000110
    evs = []
    for i in range(20):
        evs.append(_win_4688(
            "deep01.example.test", str(101 + i), str(100 + i),
            f"p{101 + i}.exe", f"p{100 + i}.exe", f"p{101 + i}.exe",
            1700000001.0 + i, ref=f"h-{i}",
        ))
    # Root 100 start, end, reuse, and child of reuse
    evs.insert(0, _win_4688("deep01.example.test", "100", "4", "p100.exe", "init.exe", "p100.exe", 1700000000.0, ref="h-root"))
    evs.append({
        "_time": "1700000050.0",
        "_raw": "EventCode=4689 ComputerName=deep01.example.test ProcessId=100 ProcessName=p100.exe",
        "index": "idx_win", "sourcetype": "win:security", "host": "deep01.example.test", "_cd": "h-end100",
    })
    evs.append(_win_4688("deep01.example.test", "100", "4", "reused.exe", "init.exe", "reused.exe", 1700000100.0, ref="h-reuse100"))
    evs.append(_win_4688("deep01.example.test", "999", "100", "late_child.exe", "reused.exe", "late_child.exe", 1700000110.0, ref="h-late"))

    with closing(mapper_store.RawSink(cdir, folder, {"index": "idx_win", "sourcetype": "win:security"})) as w:
        w.begin({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0})
        w.on_rows(evs)
        w.commit({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0}, len(evs))

    ce = {
        "groups": [
            {
                "group_id": "CG-root",
                "executable": "p100.exe",
                "host": "deep01.example.test",
                "caller": "alice",
                "linked": False,
                "executions": 1,
                "process_instances": 1,
                "distinct_commands": 1,
                "first_t": 1700000000.0,
                "last_t": 1700000000.0,
                "variants": [{
                    "variant_id": "CV-root",
                    "command_masked": "p100.exe",
                    "linked": False,
                    "executions": 1,
                    "suspicious_reasons": [],
                    "instances": [{"instance_id": "CI-root", "host": "deep01.example.test", "pid": "100", "launch_t": 1700000000.0, "is_launch": True}],
                }],
            },
            {
                "group_id": "CG-leaf",
                "executable": "p120.exe",
                "host": "deep01.example.test",
                "caller": "alice",
                "linked": False,
                "executions": 1,
                "process_instances": 1,
                "distinct_commands": 1,
                "first_t": 1700000020.0,
                "last_t": 1700000020.0,
                "variants": [{
                    "variant_id": "CV-leaf",
                    "command_masked": "p120.exe",
                    "linked": False,
                    "executions": 1,
                    "suspicious_reasons": [],
                    "instances": [{"instance_id": "CI-leaf", "host": "deep01.example.test", "pid": "120", "launch_t": 1700000020.0, "is_launch": True}],
                }],
            },
        ],
        "explicit_links": [],
    }
    res = process_lineage.reconstruct_process_lineage(cdir, ce)
    # Root 100 must have all 20 descendants (101..120) and MUST NOT include reused PID's child 999
    desc_pids = {d["pid"] for d in res["by_group"]["CG-root"]["qualified_descendants"]}
    assert "120" in desc_pids
    assert len(desc_pids) == 20
    assert "999" not in desc_pids
    # Leaf 120 must walk all 20 hops back to 100 (no silent 16-hop cap!)
    anc_pids = [p["pid"] for p in res["by_group"]["CG-leaf"]["qualified_parents"]]
    assert "100" in anc_pids and len(anc_pids) == 20


def test_scoped_receipts_never_suppress_other_host_and_linux_wired_without_c2(tmp_path):
    cdir = tmp_path / "case_scope"
    cdir.mkdir()
    db = cdir / "mapper.db"
    con = sqlite3.connect(db)
    con.executescript(mapper_store.SCHEMA)
    from voyager.analyzers.base import OBS_TABLES
    for ddl in OBS_TABLES:
        con.execute(ddl)
    con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
    # Host A has a measured_empty window [1000, 2000) in run_a; Host B has historical unmeasured in run_b
    con.execute("INSERT INTO pull_window VALUES ('seeds/hosta/raw/idx__st', 1, 1700001000.0, 1700002000.0, 0, '2026-12-18')")
    con.execute("INSERT INTO pull_window VALUES ('seeds/hostb/raw/idx__st', 1, 1700001000.0, 1700002000.0, 5, '2026-12-18')")
    process_linkage.open(con)
    process_linkage.record_window(con, "seeds/hosta/raw/idx__st", 1, 1700001000.0, 1700002000.0, 0, 0)
    # Historical Actions start on hostb with NO proc_link row
    body_b = json.dumps({
        "family": "windows", "action": "4688", "source": "idx · win:security",
        "fields": {"computer": "hostb.example.test", "new_process_id": "777", "process": "cmd.exe", "command_line": "cmd.exe /c whoami"},
    })
    con.execute(
        "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, body) VALUES (?,?,?,?,?,?,?,?)",
        ("actions", "action", "seeds/hostb/raw/idx__st", 1700001500.0, b"e1", b"r1", "raw", body_b),
    )
    # Linux audit_group: one successful execve, one failed execve, one non-exec openat
    lin_ok = json.dumps({
        "host": "lin01.example.test", "t": 1700001500.0, "action": "execve", "outcome": "success", "exit": 0,
        "process": {"pid": 800, "ppid": 799, "exe": "/usr/bin/id"}, "command": "/usr/bin/id -a",
        "actor": {"login_user": "ops"}, "idx": "idx_lin", "st": "linux:audit",
    })
    lin_fail = json.dumps({
        "host": "lin01.example.test", "t": 1700001510.0, "action": "execve", "outcome": "failure", "exit": -13,
        "process": {"pid": 801, "ppid": 799, "exe": "/usr/bin/cat"}, "command": "/usr/bin/cat /etc/shadow",
        "actor": {"login_user": "ops"}, "idx": "idx_lin", "st": "linux:audit",
    })
    lin_open = json.dumps({
        "host": "lin01.example.test", "t": 1700001520.0, "action": "openat", "outcome": "success", "exit": 3,
        "process": {"pid": 802, "ppid": 799, "exe": "/usr/bin/cat"}, "command": "cat /etc/hosts",
        "actor": {"login_user": "ops"}, "idx": "idx_lin", "st": "linux:audit",
    })
    cron = {"kind": "cron", "host": "timer.example.com", "user": "alice", "command": "daily-task", "t": 1700001450}
    con.execute("INSERT INTO an_obs(analyzer, kind, run, t, eid, ref, view, body) VALUES(?,?,?,?,?,?,?,?)",
                ("linux", "exec_cmd", "timer", cron["t"], b"timer", b"timer", "raw", json.dumps(cron)))
    unknown = json.loads(lin_fail)
    unknown.update(outcome=None, exit=None)
    for idx_i, b_s in enumerate((lin_ok, lin_fail, lin_open, json.dumps(unknown))):
        con.execute(
            "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, body) VALUES (?,?,?,?,?,?,?,?)",
            ("linux", "audit_group", "seeds/lin/raw/idx_lin__linux_audit", 1700001500.0 + idx_i * 10, b"el", f"rl{idx_i}".encode(), "raw", b_s),
        )
    con.commit()
    con.close()

    from voyager.analyzers.incident import command_evidence as ce_mod
    ce = ce_mod.build_command_evidence(cdir, {})
    hosts = {g["host"] for g in ce["groups"]}
    assert "hostb.example.test" in hosts
    timer = [g for g in ce["groups"] if g["host"] == "timer.example.com"]
    assert len(timer) == 1 and not timer[0]["process_instances"]
    assert timer[0]["records"] == timer[0]["variants"][0]["records"] == 1
    assert "lin01.example.test" in hosts
    # Only the successful execve (/usr/bin/id) should be in command_evidence for lin01 (NOT failed or openat)
    lin_groups = [g for g in ce["groups"] if g["host"] == "lin01.example.test"]
    assert len(lin_groups) == 1 and lin_groups[0]["executable"] == "id"

    res = process_lineage.reconstruct_process_lineage(cdir, ce)
    # hostb MUST still get a C2 request despite hosta's unrelated measured_empty window!
    c2_hosts = {r["origin"] for r in res["c2_requests"]}
    assert "hostb.example.test" in c2_hosts
    assert not any(req["linked"] for req in res["c2_requests"])
    # Linux MUST NEVER get a Windows C2 request!
    assert "lin01.example.test" not in c2_hosts
    import hashlib
    assert res["c2_requests"][0]["_run"] == hashlib.sha256(b"seeds/hostb/raw/idx__st").hexdigest()
    assert "seeds/hostb/raw" not in json.dumps(ce)


def test_unusual_parent_between_typical_launches_is_sampled(tmp_path):
    host = "sample.example.com"
    folder = tmp_path / "seeds/s1/raw/idx_win__win_security"
    folder.mkdir(parents=True)
    rows = [_win_4688(host, str(i), "4", exe, "init.exe", exe, 1700000001.0, ref=str(i))
            for i, exe in ((500, "timer.exe"), (501, "manual.exe"))]
    for i in range(7):
        rows.append(_win_4688(host, str(700 + i), "501" if i == 2 else "500", "daily.exe",
                              "manual.exe" if i == 2 else "timer.exe", "daily.exe", 1700000010.0 + i, ref=f"c{i}"))
    with closing(mapper_store.RawSink(tmp_path, folder, {"index": "idx_win", "sourcetype": "win:security"})) as sink:
        w = {"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0}
        sink.begin(w)
        sink.on_rows(rows)
        sink.commit(w, len(rows))
    from voyager.analyzers.incident.command_evidence import build_command_evidence
    ce = build_command_evidence(tmp_path, {})
    process_lineage.reconstruct_process_lineage(tmp_path, ce)
    group, = [g for g in ce["groups"] if g["executable"] == "daily.exe"]
    assert any(t["pid"] == "702" and "parent_change" in t["why_sampled"] for t in group["process_lineage"]["trees"])
    assert group["process_lineage"]["sampled_count"] < 7


def test_partial_sample_does_not_mark_whole_group_parent_known(tmp_path):
    cdir = tmp_path / "case_part"
    cdir.mkdir()
    folder = cdir / "seeds" / "s1" / "raw" / "idx_win__win_security"
    folder.mkdir(parents=True)
    # Only 1 of 5 instances has a retained parent; 4 are unsampled or missing
    evs = [
        _win_4688("p01.example.test", "500", "4", "svc.exe", "init.exe", "svc.exe", 1700000010.0, ref="p0"),
        _win_4688("p01.example.test", "1001", "500", "cmd.exe", "svc.exe", "cmd.exe /c echo 1", 1700000100.0, ref="p1"),
    ]
    with closing(mapper_store.RawSink(cdir, folder, {"index": "idx_win", "sourcetype": "win:security"})) as w:
        w.begin({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0})
        w.on_rows(evs)
        w.commit({"n": 1, "earliest": 1700000000.0, "latest": 1700001000.0}, 2)

    ce = {
        "groups": [{
            "group_id": "CG-part",
            "executable": "cmd.exe",
            "host": "p01.example.test",
            "caller": "alice",
            "linked": False,
            "executions": 5,
            "process_instances": 5,
            "distinct_commands": 1,
            "first_t": 1700000100.0,
            "last_t": 1700000500.0,
            "variants": [{
                "variant_id": "CV-part",
                "command_masked": "cmd.exe /c echo 1",
                "linked": False,
                "executions": 5,
                "suspicious_reasons": [],
                "instances": [
                    {"instance_id": f"CI-{i}", "host": "p01.example.test", "pid": str(1001 + i), "launch_t": 1700000100.0 + i * 100, "is_launch": True}
                    for i in range(5)
                ],
            }],
        }],
        "explicit_links": [],
    }
    res = process_lineage.reconstruct_process_lineage(cdir, ce)
    pctx = res["process_context"]["CG-part"]
    assert pctx["parent_known"] is False
    assert pctx["status"] == "partial"


def _index_fixture(tmp_path, rows):
    with closing(sqlite3.connect(tmp_path / 'mapper.db')) as con:
        process_linkage.open(con)
        con.executemany("INSERT INTO proc_link VALUES ('r',?,?, 'sample.example.com','windows',?,?,?,?,?,?,?)", rows)
        con.commit()
    return process_lineage._load_retained_index(tmp_path)


def test_duplicate_telemetry_keeps_the_richer_identity(tmp_path):
    idx = _index_fixture(tmp_path, [('a', 100, '4688', '50', '4', '', '', 'task.exe', 'init.exe'),
                                    ('b', 100, '1', '50', '4', '11111111', '22222222', 'task.exe', 'init.exe')])
    node, why = process_lineage._resolve_node(idx, 'sample.example.com', '50', 100)
    assert node and node['pguid'] == '11111111', why
    idx.close()


def test_pid_only_parent_requires_order_and_coverage(tmp_path):
    idx = _index_fixture(tmp_path, [('a', 100, '4688', '50', '4', '', '', 'task.exe', 'init.exe'),
                                    ('b', 100, '4688', '51', '50', '', '', 'job.exe', 'task.exe'),
                                    ('c', 110, '4688', '52', '50', '', '', 'late.exe', 'task.exe')])
    for pid, t in [('51', 100), ('52', 110)]:
        child, _ = process_lineage._resolve_node(idx, 'sample.example.com', pid, t)
        assert process_lineage._resolve_parent(idx, child)[0] is None
    idx.close()


def test_conflicting_parents_and_submillisecond_reuse_survive(tmp_path):
    idx = _index_fixture(tmp_path, [('a', 100, '1', '50', '4', '11111111', '22222222', 'task.exe', 'init.exe'),
                                    ('b', 100, '1', '50', '4', '11111111', '33333333', 'task.exe', 'init.exe'),
                                    ('c', 100.0001, '4688', '52', '4', '', '', 'one.exe', 'init.exe'),
                                    ('d', 100.0002, '4688', '52', '4', '', '', 'two.exe', 'init.exe')])
    assert process_lineage._resolve_node(idx, 'sample.example.com', '50', 100)[0] is None
    assert process_lineage._resolve_node(idx, 'sample.example.com', '52', 101)[0]['proc'] == 'two.exe'
    idx.close()


def test_index_does_not_materialize_unrequested_pids(tmp_path):
    idx = _index_fixture(tmp_path, [(str(i), 100, '4688', str(i), '4', '', '', 'task.exe', '') for i in range(10, 510)])
    assert idx.records.cache_info().currsize == 0
    assert process_lineage._resolve_node(idx, 'sample.example.com', '50', 100)[0]
    idx.close()


def test_precision_pair_uses_command_identity_without_collapsing_other_launches(tmp_path):
    from voyager.analyzers.incident import command_evidence
    host = 'sample.example.com'
    folder = tmp_path / 'seeds/s1/raw/idx_win__win_security'
    folder.mkdir(parents=True)
    t = 1700000010
    rows = [_win_4688(host, '71', '4', 'task.exe', 'init.exe', 'task.exe daily', t, 'first'),
            _sysmon_1(host, '71', '4', '12345678', '', 'task.exe', 'init.exe', 'task.exe daily', t + .2, 'second'),
            _win_4688(host, '71', '4', 'task.exe', 'init.exe', 'task.exe other', t + .8, 'third')]
    with closing(mapper_store.RawSink(tmp_path, folder, {'index': 'idx_win', 'sourcetype': 'win:security'})) as sink:
        w = {'n': 1, 'earliest': t - 10, 'latest': t + 60}
        sink.begin(w)
        sink.on_rows(rows)
        sink.commit(w, len(rows))
    result = command_evidence.build_command_evidence(tmp_path, {})
    assert result['stats']['unlinked_executions'] == 2
    assert result['stats']['distinct_commands'] == 2
    assert any(g.get('precision_pairs') for g in result['groups'])


def test_different_full_paths_are_not_duplicate_images(tmp_path):
    idx = _index_fixture(tmp_path, [('a', 100, '4688', '50', '4', '', '', 'C:/one/task.exe', 'init.exe'),
                                    ('b', 100, '1', '50', '4', '11111111', '22222222', 'C:/two/task.exe', 'init.exe')])
    with closing(idx):
        assert process_lineage._resolve_node(idx, 'sample.example.com', '50', 100)[0] is None
