"""Memory-bound regression test for Module 8 (directory) failed-bind burst streaming."""
import gc
import json
import tracemalloc

from voyager import mapper_store as ms
from voyager.analyzers.directory import DirectoryAnalyzer


def _seed_failed_binds(tmp_path, n_binds=4000):
    ed = tmp_path / "entities"
    pdir = ed / "groups" / "g01" / "raw" / "p00"
    pdir.mkdir(parents=True)
    meta = {"index": "main", "sourcetype": "corp:ldap", "seeds": [1]}
    (ed / "case.json").write_text(json.dumps({
        "seeds": [{"value": "admin", "group": "g01", "gi": 1, "slug": "01_admin"}],
        "groups": {"g01": {"values": ["admin"]}},
    }), encoding="utf-8")
    (pdir / "node.json").write_text(json.dumps(meta), encoding="utf-8")
    base_t = 1700000000.0
    rows = []
    for i in range(n_binds):
        t = base_t + i * 0.5
        conn = 200000 + i
        rows.append({"_time": t, "index": "main", "sourcetype": "corp:ldap", "host": "ldap1.example.com",
                     "_raw": f"conn={conn} fd=12 slot=12 connection from 198.51.100.7 to 192.0.2.10", "voyager_seeds": "1"})
        rows.append({"_time": t + 0.05, "index": "main", "sourcetype": "corp:ldap", "host": "ldap1.example.com",
                     "_raw": f'conn={conn} op=0 BIND dn="uid=admin,ou=people,dc=example,dc=com" method=128 version=3', "voyager_seeds": "1"})
        rows.append({"_time": t + 0.1, "index": "main", "sourcetype": "corp:ldap", "host": "ldap1.example.com",
                     "_raw": f"conn={conn} op=0 RESULT err=49 tag=97 nentries=0 etime=0", "voyager_seeds": "1"})
    sink = ms.RawSink(ed, pdir, meta)
    try:
        w = {"n": 1, "earliest": base_t, "latest": base_t + n_binds}
        sink.begin(w)
        for off in range(0, len(rows), 500):
            sink.rows(rows[off:off + 500])
        sink.commit(w, len(rows))
    finally:
        sink.close()
    return ed


def test_directory_failed_bind_burst_streams_without_body_retention(tmp_path):
    ed = _seed_failed_binds(tmp_path, n_binds=4000)
    an = DirectoryAnalyzer()
    gc.collect()
    tracemalloc.start()
    try:
        findings, _ = an.findings_and_facts(ed)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    bursts = [f for f in findings if f["rule"] == "directory.bind_anomaly"]
    assert len(bursts) == 1
    assert bursts[0]["count"] == 4000
    assert peak < 7_500_000, f"expected bounded streaming peak (<7.5 MB), got {peak / 1e6:.2f} MB"
