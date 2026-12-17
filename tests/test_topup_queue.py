"""Auto top-up, the job: queued from the report refresh for a module's rebuild, one case at a time, never on a case
the rebuild guard refuses, resumed when interrupted, paused when the owner stopped it; and its badge. Invented cases
only; no runner is launched, no Splunk."""
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_analyzer_interface import Typed  # noqa: E402

from app.services import workbench as wb  # noqa: E402
from app.services.workbench import reports  # noqa: E402
from voyager import analyzers, jobrun, rebuild, report_scope  # noqa: E402
from voyager.analyzers import incident  # noqa: E402

V = 9001
SCOPE = {V: {"families": {"windows"}, "rebuild": True, "analyzer": "typed_t", "module": "the example module"}}
WINDOWS = {"families": {"windows"}, "unread": False, "network": False}
_TRANSPORT = reports._topup_transport if hasattr(reports, "_topup_transport") else None


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "investigations"
    r.mkdir()
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    monkeypatch.setattr(wb.core, "_common_export_args", lambda d: ["--base", "https://splunk.example:8089"])
    # the case's current facts: Windows records the module has not measured; its original instance
    monkeypatch.setattr(report_scope, "facts", lambda d: WINDOWS)
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: True)
    monkeypatch.setattr(reports, "_topup_transport", lambda d: ["--base", "https://splunk.example:8089"],
                        raising=False)
    with mock.patch.dict(incident.REPORT_SCOPE, SCOPE), \
            mock.patch.object(analyzers, "installed", return_value={"typed_t": Typed()}):
        yield r


def case(root, slug):
    d = root / slug
    (d / "jobs").mkdir(parents=True)
    (d / "entities").mkdir()
    jobrun.write(d / "investigation.json", {"slug": slug, "name": slug, "earliest": "-7d", "latest": "now",
                                            "created": "2026-01-01T00:00:00", "version": 1})
    report_scope.record_rebuild(d, V, None, "needed")
    return d


def test_a_needed_module_rebuild_becomes_a_top_up_job(root):
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    job = jobrun.read(d / "jobs" / jid / "job.json")
    argv = job["steps"][0]["argv"]
    assert argv[argv.index("voyager.pivot_graph") + 1] == "topup"
    assert argv[argv.index("--analyzers") + 1] == "typed_t"
    assert job["lock"] == "entities" and job["meta"]["topup"] == V
    assert job["steps"][-1]["name"] == "Incident report"
    wb.jobs._spawn.assert_called_once_with(d / "jobs" / jid)
    assert report_scope.rebuilds(d)[str(V)] == {"version": V, "job": jid, "state": "queued"}
    assert reports.queue_topup(d) is None                  # queued once


def test_one_case_tops_up_at_a_time(root):
    a, b = case(root, "case-a"), case(root, "case-b")
    assert reports.queue_topup(a)
    assert reports.queue_topup(b) is None
    assert not list((b / "jobs").iterdir())
    assert report_scope.rebuilds(b)[str(V)]["state"] == "needed"


def test_a_case_the_rebuild_guard_refuses_gets_no_job(root):
    d = case(root, "case-a")
    jobrun.write(d / rebuild.MARK, {"phase": "search", "job": "rebuild-20260101-000000"})
    assert reports.queue_topup(d) is None
    assert not list((d / "jobs").iterdir()) and not wb.jobs._spawn.called


def test_an_interrupted_top_up_resumes_and_a_stopped_one_stays_paused(root):
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    jd = d / "jobs" / jid
    jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "status": "stopped"})
    with mock.patch.object(wb.jobs, "start_job") as start:
        assert reports.queue_topup(d) is None              # the owner's Stop: paused
        assert not start.called
        jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "status": "running", "pid": None})
        reports.queue_topup(d)                             # interrupted (the app stopped): resumed
        start.assert_called_once_with("case-a", jid)


def test_the_badge_says_updating_and_counts_windows_cut_short(root):
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    import sqlite3
    con = sqlite3.connect(d / "entities" / "mapper.db")
    with con:
        con.execute("CREATE TABLE an_short(analyzer TEXT, run TEXT, n INTEGER, held INTEGER, got INTEGER)")
        con.execute("INSERT INTO an_short VALUES ('typed_t', 'groups/g1/raw/a', 1, 5, 3)")
        con.execute("CREATE TABLE an_gap(analyzer TEXT, run TEXT, n INTEGER, kind TEXT, held INTEGER, got INTEGER)")
        con.executemany("INSERT INTO an_gap VALUES ('typed_t', 'groups/g1/raw/a', ?, 'short', 5, 3)", [(1,), (2,)])
    con.close()
    st = reports._rebuild_status(d)
    assert (st["topup"], st["job"], st["module"], st["short"]) == (True, jid, "the example module", 2)
    js = (Path(__file__).parent.parent / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
    assert "Updating for ${rbd.module}" in js
    assert "aged out" not in js and "retention" not in js     # #149: the cause is not known


def test_an_archived_case_gets_no_top_up(root):
    """An archived case is frozen: no top-up job is made for it, none is started."""
    from voyager import archive
    d = case(root, "case-a")
    archive.mark(d, {"at": "2026-01-02T00:00:00", "report_version": None, "token": "t"})
    assert reports.queue_topup(d) is None
    assert not list((d / "jobs").iterdir()) and not wb.jobs._spawn.called
    assert report_scope.rebuilds(d)[str(V)]["state"] == "needed"


def _finish(d, jid):
    jd = d / "jobs" / jid
    jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "status": "done", "pid": None})


def test_a_top_up_leaving_windows_it_cannot_read_settles_partial(root):
    """Windows a top-up cannot read (a single-value search, an earlier version's files, a changed search) stay
    to be rebuilt: the record settles "partial" with their count, the badge says so with the owner's Rebuild,
    and nothing is queued again by itself."""
    from voyager import topup
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    _finish(d, jid)
    with mock.patch.object(topup, "left", return_value={"windows": 3, "pulls": 0}) as left:
        st = reports._rebuild_status(d)
    left.assert_called_once_with(d / "entities", ["typed_t"])
    assert (st["state"], st["count"], st["left"], st["module"], st["topup"]) == \
        ("partial", 3, {"windows": 3}, "the example module", False)
    assert report_scope.rebuilds(d)[str(V)] == {"version": V, "job": jid, "state": "partial", "count": 3,
                                                "left": {"windows": 3}}
    with mock.patch.object(topup, "left", return_value={"windows": 3}), \
            mock.patch.object(wb.jobs, "start_job") as start:
        assert reports.queue_topup(d) is None              # never queued again by itself (#149: no loop)
        assert reports._rebuild_status(d)["count"] == 3
    assert not start.called and wb.jobs._spawn.call_count == 1
    assert [p.name for p in (d / "jobs").iterdir()] == [jid]
    js = (Path(__file__).parent.parent / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
    assert "finished with gaps" in js and "need a full rebuild" not in js     # it describes, never prescribes


def test_gaps_alone_settle_partial_with_their_kinds(root):
    """#149: a top-up that read every window but could not confirm all it held (fewer records, observations not
    found again, a failure, an earlier version's pulls) is never "done"."""
    from voyager import topup
    for left in ({"short": 1}, {"multiplicity": 2}, {"failed": 1}, {"pulls": 1}):
        d = case(root, "case-" + next(iter(left)))
        jid = reports.queue_topup(d)
        _finish(d, jid)
        with mock.patch.object(topup, "left", return_value=dict({"windows": 0}, **left)):
            st = reports._rebuild_status(d)
        assert (st["state"], st["count"], st["left"]) == ("partial", 0, left)
        wb.jobs._spawn.reset_mock()


def test_a_top_up_that_read_every_window_settles_done(root):
    from voyager import topup
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    _finish(d, jid)
    with mock.patch.object(topup, "left", return_value={"windows": 0, "pulls": 0, "short": 0}):
        assert reports._rebuild_status(d) is None
    assert report_scope.rebuilds(d)[str(V)] == {"version": V, "job": jid, "state": "done"}


def test_the_owner_rebuild_settles_a_partial_record(root):
    from voyager import topup
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    _finish(d, jid)
    with mock.patch.object(topup, "left", return_value={"windows": 2}):
        reports._rebuild_status(d)
    reports.note_rebuild(d, "rebuild-20260102-000000")
    assert report_scope.rebuilds(d)[str(V)]["state"] == "queued"


# ---------------------------------------------------------------- A4 (#151): the original instance only
LAB = {"name": "lab", "base": "https://splunk.example:8089", "locale": "en-US"}


def _settings(*instances, default=None):
    default = default or (instances[0] if instances else {"name": "", "base": "", "locale": "en-US"})
    return {"instances": list(instances), "default": default, "default_instance": default["name"], "max_jobs": 2}


def _searched(d, base):
    """An entities job of the case that searched through `base`."""
    jd = d / "jobs" / "entities-20260101-000000"
    jd.mkdir()
    jobrun.write(jd / "job.json", {"id": jd.name, "kind": "entities", "status": "done", "meta": {},
                                   "steps": [{"name": "Search", "argv": ["py", "-m", "voyager.pivot_graph", "seeds",
                                                                          str(d / "entities"), "--base", base,
                                                                          "--locale", "en-US"]}]})


def _bound(d, name):
    jobrun.write(d / "investigation.json", {**jobrun.read(d / "investigation.json"), "instance": name})


@pytest.mark.parametrize("settings,name,why", [
    (_settings({"name": "other", "base": "https://new.example.net", "locale": "en-US"}), "lab", "no longer"),
    (_settings({**LAB, "base": "https://moved.example.net"}), "lab", "elsewhere"),
])
def test_an_automatic_top_up_never_searches_another_instance(root, monkeypatch, settings, name, why):
    from voyager import voyager_settings
    monkeypatch.setattr(reports, "_topup_transport", _TRANSPORT)
    d = case(root, "case-a")
    _bound(d, name)
    _searched(d, LAB["base"])
    with mock.patch.object(voyager_settings, "load", return_value=settings):
        assert reports.queue_topup(d) is None
    assert not wb.jobs._spawn.called and [p.name for p in (d / "jobs").iterdir()] == ["entities-20260101-000000"]
    rec = report_scope.rebuilds(d)[str(V)]
    assert rec["state"] == "needed" and why in rec["refused"]
    assert why in reports._rebuild_status(d)["refused"]


def test_the_original_instance_carries_the_top_up(root, monkeypatch):
    from voyager import voyager_settings
    monkeypatch.setattr(reports, "_topup_transport", _TRANSPORT)
    d = case(root, "case-a")
    _bound(d, "lab")
    _searched(d, LAB["base"] + "/")
    other = {"name": "other", "base": "https://new.example.net", "locale": "en-US"}
    with mock.patch.object(voyager_settings, "load", return_value=_settings(other, LAB, default=other)):
        jid = reports.queue_topup(d)
    argv = jobrun.read(d / "jobs" / jid / "job.json")["steps"][0]["argv"]
    assert argv[argv.index("--base") + 1] == LAB["base"]
    assert "refused" not in report_scope.rebuilds(d)[str(V)]


def test_a_case_whose_searches_recorded_no_endpoint_is_refused(root, monkeypatch):
    from voyager import voyager_settings
    monkeypatch.setattr(reports, "_topup_transport", _TRANSPORT)
    d = case(root, "case-a")
    _bound(d, "lab")
    with mock.patch.object(voyager_settings, "load", return_value=_settings(LAB)):
        assert reports.queue_topup(d) is None
    assert "recorded no" in report_scope.rebuilds(d)[str(V)]["refused"]


# ---------------------------------------------------------------- A5 (#152): current positive facts, every version
@pytest.mark.parametrize("facts,unmeasured", [
    (None, True),                                                            # unknown facts
    ({"families": {"unix"}, "unread": False, "network": False}, True),       # the need is obsolete now
    (WINDOWS, False),                                                        # nothing left unmeasured
    (WINDOWS, None),                                                         # its coverage says nothing
])
def test_an_automatic_search_needs_current_positive_facts(root, monkeypatch, facts, unmeasured):
    monkeypatch.setattr(report_scope, "facts", lambda d: facts)
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: unmeasured)
    d = case(root, "case-a")
    assert reports.queue_topup(d) is None
    assert not wb.jobs._spawn.called and not list((d / "jobs").iterdir())


V2 = V + 1
SCOPE2 = {V2: {"families": {"windows"}, "rebuild": True, "analyzer": "typed_t", "module": "the second module"}}


def test_every_due_version_is_recorded(root, monkeypatch):
    monkeypatch.setattr(report_scope, "mapped_by", lambda d: 90)
    d = case(root, "case-a")
    report_scope.save_rebuilds(d, {})
    with mock.patch.dict(incident.REPORT_SCOPE, SCOPE2):
        report_scope.flag_rebuild(d, V2, incident.REPORT_SCOPE)
    assert {k: r["state"] for k, r in report_scope.rebuilds(d).items()} == {str(V): "needed", str(V2): "needed"}


def test_a_finished_top_up_settles_without_the_page_and_lets_the_next_need_start(root):
    from voyager import topup
    d = case(root, "case-a")
    first = reports.queue_topup(d)
    _finish(d, first)
    report_scope.record_rebuild(d, V2, None, "needed")
    with mock.patch.dict(incident.REPORT_SCOPE, SCOPE2), mock.patch.object(topup, "unread", return_value=0):
        second = reports.queue_topup(d)
    assert second and second != first
    rec = report_scope.rebuilds(d)
    assert rec[str(V)]["state"] == "done" and rec[str(V2)] == {"version": V2, "job": second, "state": "queued"}


def test_a_failed_top_up_stays_paused_and_blocks_no_other_need(root):
    d = case(root, "case-a")
    first = reports.queue_topup(d)
    jd = d / "jobs" / first
    jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "status": "failed", "pid": None})
    report_scope.record_rebuild(d, V2, None, "needed")
    with mock.patch.dict(incident.REPORT_SCOPE, SCOPE2), mock.patch.object(wb.jobs, "start_job") as start:
        second = reports.queue_topup(d)
    assert second and second != first and not start.called
    assert report_scope.rebuilds(d)[str(V)]["job"] == first


# ---------------------------------------------------------------- A6 (#153): bounded, one case at a time
def _interrupt(d, jid):
    jd = d / "jobs" / jid
    jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "status": "running", "pid": None})


def test_an_interrupted_top_up_is_resumed_a_bounded_number_of_times(root):
    d = case(root, "case-a")
    jid = reports.queue_topup(d)
    _interrupt(d, jid)
    with mock.patch.object(wb.jobs, "start_job") as start:
        got = [reports.queue_topup(d) for _ in range(reports.TOPUP_RESUMES + 2)]
    assert start.call_count == reports.TOPUP_RESUMES
    assert got == [jid] * reports.TOPUP_RESUMES + [None, None]       # a resume says which job it resumed
    assert "stopped" in reports._rebuild_status(d)["error"]


def test_a_resume_waits_for_another_cases_top_up(root):
    a, b = case(root, "case-a"), case(root, "case-b")
    jid = reports.queue_topup(a)
    _interrupt(a, jid)
    assert reports.queue_topup(b)                                    # a's is not active: b's starts
    with mock.patch.object(wb.jobs, "start_job") as start:
        assert reports.queue_topup(a) is None
    assert not start.called


def test_two_refreshes_at_once_start_one_top_up(root, monkeypatch):
    import threading
    a, b = case(root, "case-a"), case(root, "case-b")
    gate = threading.Barrier(2, timeout=0.5)

    def transport(d):
        try:
            gate.wait()                                              # both past the global check, unless serialized
        except threading.BrokenBarrierError:
            pass
        return ["--base", "https://splunk.example:8089"]
    monkeypatch.setattr(reports, "_topup_transport", transport)
    got = []
    ts = [threading.Thread(target=lambda d=d: got.append(reports.queue_topup(d))) for d in (a, b)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(5)
    assert sorted(map(bool, got)) == [False, True] and wb.jobs._spawn.call_count == 1
