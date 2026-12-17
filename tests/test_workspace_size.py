"""A report can be larger than SQLite's single-value limit. Exercise real SQLite at a smaller limit."""
import json
import sqlite3
from contextlib import closing

import pytest

from voyager import published
from voyager.analyzers import incident
from voyager.analyzers.incident import workspace
from voyager.analyzers.incident.workspace import store


def test_large_report_finishes_with_proof_and_workbook(tmp_path, monkeypatch):
    from tests.test_anomalies import build_case
    from tests.test_mapper_stream import stream_copy

    ed = tmp_path / "case" / "entities"
    build_case(tmp_path / "src")
    stream_copy(tmp_path / "src", ed)
    connect = store._connect

    def limited(*args, **kwargs):
        con = connect(*args, **kwargs)
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32768)
        return con

    monkeypatch.setattr(store, "_connect", limited)
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    bundle = workspace.read_bundle(ed)
    assert bundle["proof"] and bundle["workbook"]
    assert bundle["generation"] == bundle["snap"]["generation"] == workspace.report_generation(ed)
    assert len(json.dumps(bundle["snap"])) > 32768
    assert bundle["snap"] == workspace.read(ed)
    assert bundle["creds"] == workspace.read_creds(ed)
    assert bundle["report"] == workspace.read_report(ed) == incident.body_of(
        published.path(ed, "incident_report.html").read_text(encoding="utf-8"))

    # The proof-free fallback must also handle an oversized report without claiming the old proof.
    from voyager.analyzers.incident import behaviour

    def fail_proof(con, model):
        raise sqlite3.DataError("proof write failed")

    monkeypatch.setattr(behaviour, "write_behaviour", fail_proof)
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    fallback = workspace.read_bundle(ed)
    assert fallback["generation"] != bundle["generation"]
    assert not fallback["proof"] and fallback["workbook"]
    assert fallback["snap"]["coverage"]["temporal_evidence"]["status"] == "failed"
    assert "could not be saved" in fallback["report"]


def test_oversized_values_round_trip_and_replace_atomically(tmp_path):
    with closing(workspace._connect(tmp_path, create=True)) as con:
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 8192)
        old = {"episodes": [{"key": "example"}]}
        with con:
            con.execute("INSERT INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(old),))
        workspace.mark(tmp_path, "example", True)
        assert workspace.read(tmp_path)["episodes"][0]["marked"]
        text = "café — 🌐" * 12000
        creds = [{"ref": "K1", "value": text}]
        with con:
            store._put_value(con, "snapshot", dict(old, title=text))
            store._put_value(con, "report_html", text)
            store._put_value(con, "creds_clear", creds)
        with pytest.raises(RuntimeError), con:
            store._put_value(con, "snapshot", dict(old, title="new"))
            store._put_value(con, "report_html", "new")
            raise RuntimeError("interrupted")
        bundle = workspace.read_bundle(tmp_path)
        assert bundle["snap"]["title"] == text
        assert bundle["snap"]["episodes"][0]["marked"]
        assert bundle["report"] == workspace.read_report(tmp_path) == text
        assert bundle["creds"] == workspace.read_creds(tmp_path) == creds
        with con:
            store._put_value(con, "snapshot", old)
            store._put_value(con, "report_html", "small")
            store._put_value(con, "creds_clear", [])
        assert con.execute("SELECT count(*) FROM ws_snapshot").fetchone()[0] == 3
        assert workspace.read_report(tmp_path) == "small"
        assert not workspace.read_creds(tmp_path)
        workspace.clear(tmp_path)
        assert workspace.read_bundle(tmp_path) is None
