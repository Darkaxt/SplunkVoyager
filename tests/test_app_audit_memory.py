"""Memory-bound and single-pass regression tests for Module 7 (app_audit)."""
import gc
import json
import tracemalloc
from unittest import mock

from voyager import mapper_store as ms
from voyager.analyzers.app_audit import AppAudit
from voyager.analyzers.incident import collect


def _seed_app_audit_store(tmp_path, n_errors=4000, n_denies=500):
    ed = tmp_path / "entities"
    pdir = ed / "groups" / "g01" / "raw" / "p00"
    pdir.mkdir(parents=True)
    meta = {"index": "main", "sourcetype": "corp:app", "seeds": [1]}
    (ed / "case.json").write_text(json.dumps({
        "seeds": [{"value": "user0", "group": "g01", "gi": 1, "slug": "01_user0"}],
        "groups": {"g01": {"values": ["user0"]}},
    }), encoding="utf-8")
    (pdir / "node.json").write_text(json.dumps(meta), encoding="utf-8")
    base_t = 1700000000.0
    rows = []
    for i in range(n_errors):
        t = base_t + i * 0.05
        raw = json.dumps({
            "time": t, "level": "ERROR", "component": "billing",
            "user": f"user{i % 50}", "error": f"TimeoutError_{i % 5}",
            "message": "upstream request failed " + ("x" * 120),
            "client_ip": f"192.0.2.{(i % 20) + 1}",
        })
        rows.append({"_time": t, "index": "main", "sourcetype": "corp:app",
                     "host": "app1.example.com", "_raw": raw, "voyager_seeds": "1"})
    for i in range(n_denies):
        t = base_t + i * 0.5
        raw = json.dumps({
            "time": t, "action": "delete_role", "component": "billing",
            "user": "user0", "object": f"role_{i % 10}", "outcome": "denied",
            "error": "permission denied", "client_ip": "192.0.2.9",
        })
        rows.append({"_time": t, "index": "main", "sourcetype": "corp:app",
                     "host": "app1.example.com", "_raw": raw, "voyager_seeds": "1"})
    sink = ms.RawSink(ed, pdir, meta)
    try:
        w = {"n": 1, "earliest": base_t, "latest": base_t + 3600}
        sink.begin(w)
        for off in range(0, len(rows), 500):
            sink.rows(rows[off:off + 500])
        sink.commit(w, len(rows))
    finally:
        sink.close()
    return ed


def test_app_audit_single_pass_and_bounded_episode_memory(tmp_path):
    ed = _seed_app_audit_store(tmp_path, n_errors=4000, n_denies=500)
    an = AppAudit()
    obs_calls = 0
    orig_obs = an.observations

    def counting_obs(*a, **kw):
        nonlocal obs_calls
        obs_calls += 1
        return orig_obs(*a, **kw)

    gc.collect()
    tracemalloc.start()
    try:
        with mock.patch.object(an, "observations", side_effect=counting_obs):
            steps, (es, rs), cov = collect._module_result(an, ed)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert obs_calls == 1, f"expected single store scan, got {obs_calls}"
    rules = {s["rule"]: s["count"] for s in steps}
    assert rules.get("app_audit.error_burst") == 4000
    assert rules.get("app_audit.authz_deny") == 500
    assert peak < 4_500_000, f"expected bounded streaming peak (<4.5 MB), got {peak / 1e6:.2f} MB"
