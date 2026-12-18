"""Cloud and Tracing report scratch databases stay inside the case folder, never in system %TEMP%."""
import tempfile
from pathlib import Path
from unittest import mock

import pytest

from voyager.analyzers.cloud import Cloud
from voyager.analyzers.tracing import Tracing


def _cloud_obs():
    return {
        "kind": "cloud_console",
        "eid": b"\x01" * 16,
        "ref": b"\x02" * 16,
        "body": {
            "t": 1700000000.0,
            "rec": "r1",
            "child": 0,
            "actor": "alice",
            "source_ip": "203.0.113.5",
            "operation": "ConsoleLogin",
            "activity": "Login",
            "outcome": "success",
            "provider": "cloud",
            "service": "signin",
            "target": "",
            "change": {},
        },
    }


def _tracing_obs():
    return {
        "kind": "trace_span",
        "eid": b"\x03" * 16,
        "ref": b"\x04" * 16,
        "body": {
            "t": 1700000000.0,
            "rec": "r1",
            "tenant": "t1",
            "env": "prod",
            "service": "api",
            "operation": "GET /items",
            "trace_id": "a" * 32,
            "span_id": "b" * 16,
            "parent_span_id": None,
            "remote_span_id": None,
            "remote_parent_span_id": None,
            "transaction_id": None,
            "request_id": None,
            "correlation_id": None,
            "tracestate_keys": [],
            "peer": None,
            "actor": "alice",
            "status": "ok",
        },
    }


@pytest.mark.parametrize("which", ["cloud", "tracing"])
def test_scratch_stays_in_case_dir_not_system_temp(tmp_path, monkeypatch, which):
    sys_tmp = tmp_path / "sys_temp"
    sys_tmp.mkdir()
    entities_dir = tmp_path / "case" / "entities"
    entities_dir.mkdir(parents=True)

    for var in ("TMP", "TEMP", "TMPDIR"):
        monkeypatch.setenv(var, str(sys_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)

    seen_dirs = []
    real_td = tempfile.TemporaryDirectory

    class SpyTempDir(real_td):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            seen_dirs.append(Path(self.name))
            assert list(sys_tmp.iterdir()) == [], f"Created temp dir in system TEMP: {list(sys_tmp.iterdir())}"

    monkeypatch.setattr(tempfile, "TemporaryDirectory", SpyTempDir)

    if which == "cloud":
        an = Cloud()
        with mock.patch.object(an, "observations", return_value=[_cloud_obs()]):
            rows = list(an._iter_dedup(entities_dir))
        assert len(rows) == 1
    else:
        an = Tracing()
        with mock.patch.object(an, "observations", return_value=[_tracing_obs()]):
            list(an._collect_groups(entities_dir))

    assert len(seen_dirs) == 1
    assert seen_dirs[0].is_relative_to(entities_dir), f"Scratch {seen_dirs[0]} is outside {entities_dir}"
    assert list(sys_tmp.iterdir()) == []
    scratch = entities_dir / ".scratch"
    assert scratch.is_dir() and list(scratch.iterdir()) == []
