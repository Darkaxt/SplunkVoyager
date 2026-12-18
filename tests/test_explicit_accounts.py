"""Ordinary additive searches for explicit account use. No real transport."""
import base64
import sys
from unittest import mock

import pytest
from test_topup_r4 import _stored

from app.services import workbench as wb
from app.services.workbench import reports
from voyager import cred_seeds, jobrun, pivot_graph as pg, published
from voyager.analyzers import incident


def _ready(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing
    d, ed, sp = _stored(tmp_path, monkeypatch, launch=False)
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        con.execute("UPDATE an_win SET ver = 2 WHERE analyzer = 'actions'")
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    monkeypatch.setattr(reports, "COMPACT_FIRST", __import__("threading").Event())
    reports.COMPACT_FIRST.set()
    return d, ed, sp


def _run(d, jid):
    argv = jobrun.read(d / "jobs" / jid / "job.json")["steps"][0]["argv"]
    assert "bob" not in argv and "--credentials" not in argv
    with mock.patch.object(sys, "argv", ["pivot_graph", *argv[argv.index("voyager.pivot_graph") + 1:]]):
        pg.main()


def test_automatic_account_pull_uses_ordinary_search_and_does_not_repeat(tmp_path, monkeypatch):
    d, ed, sp = _ready(tmp_path, monkeypatch)
    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    assert not cred_seeds.pending(ed)
    html = published.path(ed, "incident_report.html").read_text(encoding="utf8")
    assert "explicit-credential use" in html.split("<h2>Credentials found</h2>")[1].split("<h2>")[0]
    from voyager.analyzers.incident import workspace
    from voyager.analyzers.incident.pdf_report.accounts import _sec_credentials
    snap = workspace.read(ed)
    assert snap["explicit_accounts"][0]["account"] == "bob"
    assert "explicit-credential use" in _sec_credentials([], snap)[0]
    before = jobrun.read(ed / "case.json")
    with mock.patch.object(sp, "create", wraps=sp.create) as create:
        _run(d, jid)
    assert all("bob" in c.args[1] and "alice" not in c.args[1] for c in create.call_args_list)
    case = jobrun.read(ed / "case.json")
    assert case["groups"]["g1"] == before["groups"]["g1"]
    assert [s["value"] for s in case["seeds"]] == ["alice", "bob"]
    added = case["seeds"][1]
    assert added["kind"] == "explicit_account" and added["done"]
    assert added["search"] == before["groups"]["g1"]["search"]
    assert sp.created == [("stage1", "search")] * 2 + [("raw", "search")]  # two days in daily chunks
    assert not cred_seeds.auto_added(ed, prune_stale=True)
    jobrun.modify(d / "jobs" / jid / "job.json", lambda j: j.update(status="done"))
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    next_job = reports.refresh_report(d.name)
    assert jobrun.read(d / 'jobs' / next_job / 'job.json')['meta']['analyzers'] == ['origins']


def test_account_scope_rechecks_dismissal_before_search(tmp_path, monkeypatch):
    d, ed, sp = _ready(tmp_path, monkeypatch)
    wb.compact_idle_tick()
    jobs = list((d / "jobs").glob("entities-*"))
    assert len(jobs) == 1
    cred_seeds.dismiss(ed, ["bob"])
    _run(d, jobs[0].name)
    assert not sp.created and len(jobrun.read(ed / "case.json")["seeds"]) == 1


def test_explicit_targets_require_a_key_caller_and_not_a_machine_system_or_self():
    from test_kerberos import ExplicitTargetCommandTest as E
    from voyager import explicit_accounts
    from voyager.analyzers.incident.kerberos import analyze_kerberos
    events = []
    for i, (caller, target) in enumerate([("other", "eve"), ("alice", "ALICE"), ("alice", "server$"),
                                          ("alice", "SYSTEM"), ("alice", "LOCAL SERVICE"), ("alice", "*"),
                                          ("alice", "bob"), ("alice", "Bob"), ("alice", "carol")]):
        src, t, host, raw, ep = E.explicit(10 + i)
        raw = raw.replace('"alice"', f'"{caller}"').replace('"bob"', f'"{target}"')
        if target == "carol":
            raw = "base64:" + base64.b64encode(raw.encode()).decode()
        events.append((src, t, host, raw, ep))
    rows = explicit_accounts.rows({"seeds": [{"value": "alice"}]}, analyze_kerberos(raw_events=events))
    assert {r["account"].lower() for r in rows} == {"bob", "carol"}
    assert len(rows) == 2
    case = {"seeds": [{"value": "alice"}, {"value": "bob", "kind": "explicit_account"}]}
    assert not explicit_accounts.rows(case, {"account_uses": [("bob", "", "carol", "")]})


@pytest.mark.parametrize("block", ["archive", "instance", "dismissed"])
def test_automatic_account_search_respects_case_boundaries(tmp_path, monkeypatch, block):
    from voyager import archive, voyager_settings
    d, ed, sp = _ready(tmp_path, monkeypatch)
    if block == "archive":
        monkeypatch.setattr(archive, "frozen", lambda _: {"job": "frozen"})
    elif block == "instance":
        monkeypatch.setattr(voyager_settings, "load", lambda: {"instances": []})
    else:
        cred_seeds.dismiss(ed, ["bob"])
    jid = reports.refresh_report(d.name)
    if block == 'dismissed':
        assert jobrun.read(d / 'jobs' / jid / 'job.json')['meta']['analyzers'] == ['origins']
    else:
        assert jid is None
    assert not sp.created


def test_qualified_key_matches_a_bare_caller_only_when_unambiguous():
    from voyager.explicit_accounts import rows
    case = {"seeds": [{"value": "alice@example.com"}]}
    uses = {"account_uses": [("alice", "", "bob", "")]}
    assert [r["account"] for r in rows(case, uses)] == ["bob"]
    case["seeds"].append({"value": "alice@example.net"})
    assert not rows(case, uses)
