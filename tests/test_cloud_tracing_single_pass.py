"""Single-pass regression tests for cloud and tracing findings_and_facts."""
import json
from unittest import mock

from voyager import mapper_store as ms
from voyager.analyzers.cloud import Cloud
from voyager.analyzers.incident import collect
from voyager.analyzers.tracing import Tracing


def _seed_store(tmp_path):
    ed = tmp_path / "entities"
    pdir = ed / "groups" / "g01" / "raw" / "p00"
    pdir.mkdir(parents=True)
    meta = {"index": "main", "sourcetype": "corp:app", "seeds": [1]}
    (ed / "case.json").write_text(json.dumps({
        "seeds": [{"value": "alice", "group": "g01", "gi": 1, "slug": "01_alice"}],
        "groups": {"g01": {"values": ["alice"]}},
    }), encoding="utf-8")
    (pdir / "node.json").write_text(json.dumps(meta), encoding="utf-8")
    t0 = 1700000000.0
    rows = [
        {"_time": t0, "index": "main", "sourcetype": "corp:cloud", "host": "cloud.example.com",
         "_raw": json.dumps({
             "eventTime": "2023-11-14T22:13:20Z", "eventSource": "signin.example.com",
             "eventName": "ConsoleLogin", "sourceIPAddress": "192.0.2.5",
             "userIdentity": {"type": "IAMUser", "userName": "alice", "accountId": "111122223333"},
             "responseElements": {"ConsoleLogin": "Success"},
         }), "voyager_seeds": "1"},
        {"_time": t0 + 10, "index": "main", "sourcetype": "corp:cloud", "host": "cloud.example.com",
         "_raw": json.dumps({
             "eventTime": "2023-11-14T22:13:30Z", "eventSource": "sts.example.com",
             "eventName": "AssumeRole", "sourceIPAddress": "192.0.2.5",
             "userIdentity": {"type": "IAMUser", "userName": "alice", "accountId": "111122223333"},
             "requestParameters": {"roleArn": "arn:example:iam::111122223333:role/AdminRole"},
         }), "voyager_seeds": "1"},
        {"_time": t0 + 20, "index": "main", "sourcetype": "corp:http", "host": "edge1.example.com",
         "_raw": ('192.0.2.17 - - [14/Nov/2023:22:13:40 +0000] "GET /items HTTP/1.1" 200 219 '
                  'traceparent=00-00000000000000004bf92f3577b34da6-00f067aa0ba902b7-01 X-Request-ID=req-A471'),
         "voyager_seeds": "1"},
        {"_time": t0 + 21, "index": "main", "sourcetype": "corp:app", "host": "api1.example.com",
         "_raw": json.dumps({
             "time": "2023-11-14T22:13:41Z", "level": "INFO", "message": "request finished",
             "service": {"name": "orders"},
             "trace_id": "00000000000000004bf92f3577b34da6", "span_id": "00f067aa0ba902b8",
             "parent_span_id": "00f067aa0ba902b7", "request_id": "req-A471", "status": 200,
         }), "voyager_seeds": "1"},
    ]
    sink = ms.RawSink(ed, pdir, meta)
    try:
        w = {"n": 1, "earliest": t0, "latest": t0 + 3600}
        sink.begin(w)
        sink.rows(rows)
        sink.commit(w, len(rows))
    finally:
        sink.close()
    return ed


def test_cloud_and_tracing_run_single_store_pass_per_report(tmp_path):
    ed = _seed_store(tmp_path)
    for cls in (Cloud, Tracing):
        an = cls()
        calls = 0
        orig = an.observations

        def counting(*a, _orig=orig, **kw):
            nonlocal calls
            calls += 1
            return _orig(*a, **kw)

        with mock.patch.object(an, "observations", side_effect=counting):
            steps, (es, rs), cov = collect._module_result(an, ed)
        assert calls == 1, f"{an.name}: expected 1 observations() pass, got {calls}"
        assert steps, f"{an.name}: expected findings"
