"""Auto top-up, the queue (round 4): what the trigger may queue for a case whose store has pulls to read again.
Never on a case the rebuild guard refuses, never without current positive facts, and only through the case's own
Splunk instance, found by its exact name and compared with where its searches went (D3: a preview's ineligibility
queues nothing and latches nothing). The attempt's own lifecycle is in test_topup_r4. Invented cases only; no
runner is launched, no Splunk."""
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_analyzer_interface import Typed  # noqa: E402

from app.services import workbench as wb  # noqa: E402
from app.services.workbench import reports  # noqa: E402
from voyager import analyzers, jobrun, rebuild, report_scope, topup, voyager_settings  # noqa: E402
from voyager.analyzers import incident  # noqa: E402

V = 9001
SCOPE = {V: {"families": {"windows"}, "rebuild": True, "analyzer": "typed_t", "module": "the example module"}}
WINDOWS = {"families": {"windows"}, "unread": False, "network": False}
LAB = {"name": "lab", "base": "https://splunk.example:8089", "locale": "en-US"}


def _settings(*instances, default=None):
    default = default or (instances[0] if instances else {"name": "", "base": "", "locale": "en-US"})
    return {"instances": list(instances), "default": default, "default_instance": default["name"], "max_jobs": 2}


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "investigations"
    r.mkdir()
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    # the case's current facts: Windows records the module has not measured; the store has a pull to read again
    monkeypatch.setattr(report_scope, "facts", lambda d: WINDOWS)
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: True)
    monkeypatch.setattr(topup, "plan", lambda ed, names: {"groups/g1/raw/a": list(names)})
    monkeypatch.setattr(topup, "left", lambda ed, names: {"windows": 1, "pulls": 0, "not_updated": 0, "unread": 0,
                                                          "failed": 0})
    monkeypatch.setattr(topup, "revision", lambda ed: 0)
    settings = {"now": _settings(LAB)}
    monkeypatch.setattr(voyager_settings, "load", lambda: settings["now"])
    typed = {v: s for v, s in incident.REPORT_SCOPE.items() if isinstance(s, dict) and s.get("analyzer")}
    with mock.patch.dict(incident.REPORT_SCOPE, {**{v: {k: x for k, x in s.items() if k != "analyzer"}
                                                    for v, s in typed.items()}, **SCOPE}), \
            mock.patch.object(analyzers, "installed", return_value={"typed_t": Typed()}):
        yield r, settings


def case(root, slug="case-a", searched=LAB["base"]):
    r, _ = root
    d = r / slug
    (d / "jobs").mkdir(parents=True)
    raw = d / "entities/groups/g1/raw/a"
    raw.mkdir(parents=True)
    jobrun.write(raw / "manifest.json", {"app": "search"})
    jobrun.write(d / "investigation.json", {"slug": slug, "name": slug, "instance": "lab", "earliest": "-7d",
                                            "latest": "now", "created": "2026-01-01T00:00:00", "version": 1})
    jobrun.write(d / "entities" / "case.json", {"seeds": [{"slug": "01_k", "value": "alice"}], "groups": {}})
    if searched:                                    # an entities job of the case that searched through it
        jd = d / "jobs" / "entities-20260101-000000"
        jd.mkdir()
        jobrun.write(jd / "job.json", {"id": jd.name, "kind": "entities", "status": "done", "meta": {},
                                       "steps": [{"name": "Search", "argv": [
                                           "py", "-m", "voyager.pivot_graph", "seeds", str(d / "entities"),
                                           "--base", searched, "--locale", "en-US"]}]})
    return d


def _jobs(d):
    return sorted(p.name for p in (d / "jobs").iterdir())


def test_an_eligible_case_gets_one_top_up_job_on_its_own_instance(root):
    _, settings = root
    other = {"name": "other", "base": "https://new.example.net", "locale": "en-US"}
    settings["now"] = _settings(other, LAB, default=other)          # the default instance is another one
    d = case(root, searched=LAB["base"] + "/")
    assert [s["state"] for s in reports.topup_state(d)] == ["eligible"]
    jid = reports.queue_topup(d)
    argv = jobrun.read(d / "jobs" / jid / "job.json")["steps"][0]["argv"]
    assert argv[argv.index("voyager.pivot_graph") + 1] == "topup"
    assert argv[argv.index("--base") + 1] == LAB["base"] and argv[argv.index("--locale") + 1] == "en-US"
    wb.jobs._spawn.assert_called_once_with(d / "jobs" / jid)


def test_a_case_the_rebuild_guard_refuses_gets_no_job(root):
    d = case(root)
    jobrun.write(d / rebuild.MARK, {"phase": "search", "job": "rebuild-20260101-000000"})
    assert reports.queue_topup(d) is None
    assert _jobs(d) == ["entities-20260101-000000"] and not wb.jobs._spawn.called


@pytest.mark.parametrize("facts,unmeasured", [
    (None, True),                                                            # unknown facts
    ({"families": {"unix"}, "unread": False, "network": False}, True),       # the need is obsolete now
    (WINDOWS, False),                                                        # nothing left unmeasured
    (WINDOWS, None),                                                         # its coverage says nothing
])
def test_an_automatic_search_needs_current_positive_facts(root, monkeypatch, facts, unmeasured):
    monkeypatch.setattr(report_scope, "facts", lambda d: facts)
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: unmeasured)
    d = case(root)
    assert reports.queue_topup(d) is None
    assert _jobs(d) == ["entities-20260101-000000"] and not wb.jobs._spawn.called


@pytest.mark.parametrize("instances,searched,why", [
    ([{"name": "other", "base": "https://new.example.net", "locale": "en-US"}], LAB["base"], "no longer"),
    ([{**LAB, "base": "https://moved.example.net"}], LAB["base"], "elsewhere"),
    ([LAB], None, "recorded no"),
])
def test_an_automatic_top_up_never_searches_another_instance(root, instances, searched, why):
    _, settings = root
    settings["now"] = _settings(*instances)
    d = case(root, searched=searched)
    (st,) = reports.topup_state(d)
    assert st["state"] == "ineligible" and why in st["reason"]
    before = _jobs(d)
    assert reports.queue_topup(d) is None                    # a preview: nothing queued, nothing latched (D3)
    assert _jobs(d) == before and not wb.jobs._spawn.called
    settings["now"] = _settings(LAB)
    if searched:
        assert [s["state"] for s in reports.topup_state(d)] == ["eligible"]


def test_an_endpoint_keeps_its_port_and_path_case():
    """R6 (A2): scheme and host compare case-insensitively; port and path case stay."""
    e = topup.endpoint
    assert e("HTTPS://Splunk.Example:8089/Splunk/") == e("https://splunk.example:8089/Splunk")
    assert e("https://splunk.example:8089/Splunk") != e("https://splunk.example:8089/splunk")
    assert e("https://splunk.example:8089") != e("https://splunk.example")
