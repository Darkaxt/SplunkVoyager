"""Regression tests for proof-preserving storage compaction, export completeness, legacy import, and report parity."""
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store as ms  # noqa: E402
from voyager import splunk_export as se  # noqa: E402
from voyager import published  # noqa: E402
from voyager import storage_compact as sc  # noqa: E402
from voyager.analyzers.anomalies import SCHEMA as ANOM_SCHEMA  # noqa: E402
from voyager.analyzers.auth import report as auth_report  # noqa: E402
from voyager.analyzers.auth import store as auth_store  # noqa: E402
from voyager.analyzers.incident import kerberos  # noqa: E402


def _make_attack_db(path: Path, *, populated=True, full_schema=True, source_sha256=None):
    path.unlink(missing_ok=True)
    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE payload (id INTEGER PRIMARY KEY, cat TEXT, phase TEXT, target INTEGER);"
            "CREATE TABLE grp (id INTEGER PRIMARY KEY, payload INTEGER, target INTEGER, requests INTEGER, srcset INTEGER);"
        )
        if full_schema:
            con.executescript(
                "CREATE TABLE target (id INTEGER PRIMARY KEY, site TEXT, path TEXT);"
                "CREATE TABLE ip (id INTEGER PRIMARY KEY, ip TEXT);"
                "CREATE TABLE srcset_ip (srcset INTEGER, ip INTEGER, PRIMARY KEY (srcset, ip)) WITHOUT ROWID;"
            )
        if populated:
            if full_schema:
                con.execute("INSERT INTO target VALUES (1, 'app.example.test', '/login')")
                con.execute("INSERT INTO ip VALUES (1, '198.51.100.7')")
                con.execute("INSERT INTO srcset_ip VALUES (1, 1)")
            con.execute("INSERT INTO payload VALUES (1, 'sqli', 'exploitation', 1)")
            con.execute("INSERT INTO grp VALUES (1, 1, 1, 5, 1)")
            con.execute("INSERT INTO meta VALUES ('store', ?)",
                        (json.dumps({"version": 1, "payloads": 1, "groups": 1}),))
            ameta = {"source_sha256": source_sha256} if source_sha256 else {}
            con.execute("INSERT INTO meta VALUES ('analysis_meta', ?)", (json.dumps(ameta),))
        con.commit()
    finally:
        con.close()


def _make_valid_net_derived(nd: Path, *, source_sha256=None):
    (nd / "findings").mkdir(parents=True, exist_ok=True)
    _make_attack_db(nd / "attack.db", populated=True, full_schema=True, source_sha256=source_sha256)
    (nd / "analysis.view.json").write_text(json.dumps({
        "units": [{"unit_id": "u1", "effective_category": "sqli"}],
        "meta": {"voyager_view": {"attack_units": 1, "shown": 1, "units": {"sqli": 1}, "groups": 1}},
    }), encoding="utf-8")
    (nd / "findings" / "summary.json").write_text(json.dumps({
        "counts": {"sources": 1, "callbacks": 0, "targets": 1, "credentials": 0},
        "files": {"sources": "sources.jsonl", "targets": "targets.jsonl"},
    }), encoding="utf-8")
    (nd / "findings" / "sources.jsonl").write_text('{"value": "198.51.100.7", "requests": 5}\n', encoding="utf-8")
    (nd / "findings" / "targets.jsonl").write_text('{"site": "app.example.test", "requests": 5}\n', encoding="utf-8")
    (nd / "report.html").write_text(
        "<!doctype html><html><head><title>Network Report</title></head><body>"
        + ("<div>Payload Analyzer report content</div>" * 10) + "</body></html>",
        encoding="utf-8",
    )


def _win_xml(eid, acct, ip, *, pkg="Kerberos", ltype="3", elevated="%%1843", status="0x0",
             svc="", enc="", host="SRV01.example.local", pad=""):
    extra = ""
    if svc:
        extra += f"<Data Name='ServiceName'>{svc}</Data>"
    if enc:
        extra += f"<Data Name='TicketEncryptionType'>{enc}</Data>"
    return (
        f"<Event><System><EventID>{eid}</EventID><Computer>{host}</Computer></System>"
        f"<EventData><Data Name='TargetUserName'>{acct}</Data><Data Name='SubjectUserName'>svc_acct</Data>"
        f"<Data Name='IpAddress'>{ip}</Data><Data Name='AuthenticationPackageName'>{pkg}</Data>"
        f"<Data Name='LogonType'>{ltype}</Data><Data Name='ElevatedToken'>{elevated}</Data>"
        f"<Data Name='Status'>{status}</Data>{extra}</EventData>"
        f"<RenderingInfo>{pad or ('x' * 600)}</RenderingInfo></Event>"
    )


class StorageCompactTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_p0_3_kind_ex_epoch_seconds_preserves_anomalous_hour_and_fails_closed(self):
        """Production mapper_store stores kind_ex.hr as epoch seconds (int(t // 3600 * 3600)).
        An anomaly at hour 25 MUST keep its kind_ex example; and if detect.analyse fails, compaction
        must fail closed and prune nothing."""
        inv = self.root / "case-d1"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_epoch_hr = (1765000800 // 3600) * 3600
            anom_hr = base_epoch_hr + 25 * 3600
            ps_hr = base_epoch_hr + 17 * 3600
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"anom25", run, anom_hr + 120, "app", "app:log", "SRV01", "test.rule", "anomaly hit at hr 25"),
            )
            for i in range(50):
                hr = base_epoch_hr + i * 3600
                t = hr + 15
                if hr == ps_hr:
                    raw = "2026-12-10 10:00:00 powershell.exe -EncodedCommand SQBFAFgA"
                elif hr == anom_hr:
                    raw = f"2026-12-10 18:00:00 benign-looking line inside anomalous hour {i}"
                else:
                    raw = f"2026-12-10 00:00:00 benign heartbeat status ok seq={i} " + ("a" * 300)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, t, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)",
                                (run, "", "sig-hb", 50, t, t + 50 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-hb", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # Fail-closed check: if anomaly analysis raises, nothing may be pruned!
        from voyager.analyzers.anomalies import detect
        with mock.patch.object(detect, "analyse", side_effect=RuntimeError("boom")):
            fail_res = sc.compact_mapper_db(ed)
        self.assertTrue(fail_res["aborted"])
        self.assertEqual(fail_res["kind_ex_dropped"], 0)

        # Normal run: prunes routine duplicates while preserving anom_hr ± 3600 and PS hour
        res = sc.compact_mapper_db(ed)
        self.assertGreater(res["kind_ex_dropped"], 30)
        con = sqlite3.connect(str(db))
        try:
            kept_hrs = {r[0] for r in con.execute("SELECT hr FROM kind_ex WHERE sig='sig-hb'")}
            self.assertIn(base_epoch_hr, kept_hrs)
            self.assertIn(base_epoch_hr + 49 * 3600, kept_hrs)
            self.assertIn(anom_hr, kept_hrs)
            self.assertIn(anom_hr - 3600, kept_hrs)
            self.assertIn(anom_hr + 3600, kept_hrs)
            self.assertIn(ps_hr, kept_hrs)
        finally:
            con.close()

    def test_p1_5_seen_and_co_seen_dedup_preserved_for_later_pulls(self):
        """Compaction must NOT drop global seen/co_seen dedup keys, or a later run pulling the same
        event will double-count it."""
        inv = self.root / "case-d2"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        case = {"seeds": [
            {"value": "alice", "slug": "01_alice"},
            {"value": "192.0.2.55", "slug": "02_ip"},
        ]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")
        shared_event = {
            "_time": "2026-12-10T10:00:00Z",
            "_raw": "2026-12-10 10:00:00 INFO user=alice ip=192.0.2.55 action=login",
            "index": "app", "sourcetype": "app:log", "host": "APP01",
        }
        f1 = ed / "seeds" / "01_alice" / "raw" / "app__log"
        f1.mkdir(parents=True)
        meta = {"index": "app", "sourcetype": "app:log"}
        sink1 = ms.RawSink(ed, f1, meta, case)
        try:
            sink1.begin({"n": 1, "earliest": None, "latest": None})
            sink1.rows([shared_event])
            sink1.commit({"n": 1, "earliest": None, "latest": None}, 1)
        finally:
            sink1.close()
        (f1 / "node.json").write_text(json.dumps(meta), encoding="utf-8")

        sc.compact_mapper_db(ed)

        f2 = ed / "seeds" / "02_ip" / "raw" / "app__log"
        f2.mkdir(parents=True)
        sink2 = ms.RawSink(ed, f2, meta, case)
        try:
            sink2.begin({"n": 1, "earliest": None, "latest": None})
            sink2.rows([shared_event])
            sink2.commit({"n": 1, "earliest": None, "latest": None}, 1)
        finally:
            sink2.close()

        con = sqlite3.connect(str(ed / "mapper.db"))
        try:
            self.assertEqual(con.execute("SELECT sum(nev) FROM pt").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT sum(n) FROM co").fetchone()[0], 1)
        finally:
            con.close()

    def test_p0_2_network_raw_kept_when_derived_empty_incomplete_or_mismatched(self):
        """Never delete raw network files when attack.db/view/findings/report are empty, missing
        consumer tables, or fail source_sha256 reconciliation."""
        inv = self.root / "case-d3"
        # 1. Empty/stub derived files
        nd_empty = inv / "network" / "net-empty"
        (nd_empty / "findings").mkdir(parents=True)
        (nd_empty / "export").mkdir(parents=True)
        _make_attack_db(nd_empty / "attack.db", populated=False)
        (nd_empty / "analysis.view.json").write_text("{}", encoding="utf-8")
        (nd_empty / "findings" / "summary.json").write_text("{}", encoding="utf-8")
        (nd_empty / "report.html").write_text("", encoding="utf-8")
        (nd_empty / "requests.jsonl").write_text('{"site":"a.test","uri_path":"/x"}\n' * 100, encoding="utf-8")
        (nd_empty / "export" / "part-0001.jsonl").write_text('{"_raw":"req"}\n' * 50, encoding="utf-8")

        # 2. Missing consumer tables (target/ip/srcset_ip missing)
        nd_partial = inv / "network" / "net-partial"
        nd_partial.mkdir(parents=True)
        _make_valid_net_derived(nd_partial)
        _make_attack_db(nd_partial / "attack.db", populated=True, full_schema=False)
        (nd_partial / "requests.jsonl").write_text('{"site":"p.test"}\n' * 50, encoding="utf-8")

        # 3. Valid non-empty derived files covering requests.jsonl, export/manifest.json, and analysis.json.gz
        import gzip
        nd_ok = inv / "network" / "net-ok"
        (nd_ok / "export").mkdir(parents=True)
        (nd_ok / "slices").mkdir(parents=True)
        req_bytes = b'{"site":"app.example.test","uri_path":"/login"}\n' * 500
        (nd_ok / "requests.jsonl").write_bytes(req_bytes)
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        _make_valid_net_derived(nd_ok, source_sha256=req_sha)
        (nd_ok / "export" / "part-0001.jsonl").write_text("x" * 10000, encoding="utf-8")
        (nd_ok / "export" / "manifest.json").write_text(json.dumps({
            "version": 1, "windows": [{"n": 1, "state": "done", "records": 500}],
        }), encoding="utf-8")
        (nd_ok / "slices" / "s0001.jsonl").write_text("y" * 5000, encoding="utf-8")
        with gzip.open(nd_ok / "analysis.json.gz", "wb") as gz:
            gz.write(json.dumps({
                "meta": {"source_sha256": req_sha},
                "units": [{"unit_id": "u1", "effective_category": "sqli"}],
            }).encode("utf-8"))

        # 4. Valid derived files whose source_sha256 mismatches requests.jsonl
        nd_mismatch = inv / "network" / "net-mismatch"
        nd_mismatch.mkdir(parents=True)
        (nd_mismatch / "requests.jsonl").write_bytes(b'{"site":"other.test"}\n' * 50)
        _make_valid_net_derived(nd_mismatch, source_sha256="0" * 64)

        info = sc.inspect_investigation(inv)
        self.assertEqual([r["run"] for r in info["conversion_runs"]], ["net-ok"])     # export-era: not savings (#81)

        sc.compact_investigation(inv)
        self.assertTrue((nd_empty / "requests.jsonl").is_file())
        self.assertTrue((nd_empty / "export" / "part-0001.jsonl").is_file())
        self.assertTrue((nd_partial / "requests.jsonl").is_file())
        self.assertTrue((nd_mismatch / "requests.jsonl").is_file())
        # an export-era run is left as it is until a conversion is asked for (#81)
        self.assertTrue((nd_ok / "requests.jsonl").is_file())
        self.assertTrue((nd_ok / "export").is_dir())
        self.assertTrue((nd_ok / "slices").is_dir())
        self.assertTrue((nd_ok / "analysis.json.gz").is_file())
        self.assertTrue((nd_ok / "attack.db").is_file())
        self.assertTrue((nd_ok / "report.html").is_file())

    def test_p0_1_in_place_vacuum_preserves_concurrent_wal_writer_commit(self):
        """Reproduces the auditor's WAL interleaving: a second SQLite connection commits a new row
        and closes right before VACUUM runs. With in-place VACUUM (no temp copy-and-replace), the
        concurrently committed row MUST survive intact."""
        inv = self.root / "case-d4"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_hr = (1765000800 // 3600) * 3600
            for i in range(30):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat ok seq={i} " + ("x" * 200)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 1, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig1", 30, hr, hr + 30 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig1", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # Interleave a second WAL connection committing a brand-new anom_hit right as space is returned!
        real_ret = sc._return_space

        def _interleaved_ret(db_path, budget, **kw):
            c2 = sqlite3.connect(str(db_path), timeout=10)
            try:
                c2.execute(
                    "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                    (b"wal_commit_1", run, 1765999999.0, "app", "app:log", "SRV09", "web.sqli", "concurrent wal proof"),
                )
                c2.commit()
            finally:
                c2.close()
            return real_ret(db_path, budget, **kw)

        with mock.patch.object(sc.reclaim, "_return_space", side_effect=_interleaved_ret):
            res = sc.compact_mapper_db(ed)

        self.assertFalse(res.get("failed"), res.get("reason"))
        self.assertEqual(res.get("method"), "rewrite")
        con = sqlite3.connect(str(db))
        try:
            row = con.execute("SELECT raw FROM anom_hit WHERE h = ?", (b"wal_commit_1",)).fetchone()
            self.assertIsNotNone(row, "concurrent WAL commit was lost during VACUUM!")
            self.assertEqual(row[0], "concurrent wal proof")
        finally:
            con.close()

    def test_p1a_download_job_empty_probes_on_positive_result_count_never_marked_done(self):
        """P1a: when Splunk announces resultCount=100 and both /results and /events probes return
        empty, download_job must note a short download and run() must NEVER mark the window done."""
        class EmptyPage:
            content = b'{"results": []}'

            def json(self):
                return {"results": []}

        class SpEmpty:
            def __init__(self):
                self.n = 0
                self.cancelled = []

            def create(self, *a, **k):
                self.n += 1
                return f"job.{self.n}"

            def job(self, sid):
                return {"isDone": True, "resultCount": 100, "eventCount": 100, "reportSearch": "stats"}

            def results_page(self, sid, app, offset, count, fmt, endpoint):
                return EmptyPage()

            def control(self, sid, action, **kw):
                self.cancelled.append((sid, action))

            def find_jobs(self, marker):
                return []

        notes = []
        with mock.patch.object(se, "log", lambda m="": None):
            got = se.download_job(SpEmpty(), "job.1", "search",
                                  {"resultCount": 100, "eventCount": 100, "reportSearch": "stats"},
                                  self.root / "out.jsonl", "jsonl", 100, quiet=True, notes=notes)
        self.assertEqual(got, 0)
        self.assertTrue(any("short download: 0 of 100" in n for n in notes), notes)

        # Full run() must retry and fail the window, NEVER mark it done or commit sink!
        out_dir = self.root / "export-fail"
        out_dir.mkdir()
        commits = []

        class TestSink:
            def done(self, n):
                return False

            def begin(self, w):
                pass

            def rows(self, rs):
                pass

            def commit(self, w, rec):
                commits.append((w["n"], rec))

            def abort(self, w):
                pass

        import argparse
        args = argparse.Namespace(
            query="index=app", out_dir=str(out_dir), earliest="2026-12-10T00:00:00",
            latest="2026-12-10T01:00:00", chunk="1h", max_chunk=None, grow=False,
            quota_mb=0, retry_failed=False, app="search", format="jsonl", search_level=None,
            mask=None, windows=None, max_jobs=1, job_ttl=600, poll=0, max_attempts=2,
            accept_incomplete=False, keep_jobs=False, page_size=100, no_pack=True, merge=False,
        )
        with mock.patch.object(se, "log", lambda m="": None), \
                mock.patch.object(se, "summarize", lambda *a, **k: None), \
                mock.patch.object(se, "keep_awake", lambda on: None):
            try:
                se.run(args, SpEmpty(), sink=TestSink())
            except SystemExit:
                pass
        man = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(commits, [], "empty download for resultCount=100 must never commit!")
        self.assertEqual(man["windows"][0]["state"], "failed")

        # Legitimate 0-result reportSearch must still succeed cleanly with no warning note!
        notes_zero = []
        with mock.patch.object(se, "log", lambda m="": None):
            got0 = se.download_job(SpEmpty(), "job.2", "search",
                                   {"resultCount": 0, "eventCount": 50, "reportSearch": "stats"},
                                   self.root / "zero.jsonl", "jsonl", 100, quiet=True, notes=notes_zero)
        self.assertEqual(got0, 0)
        self.assertEqual(notes_zero, [])

    def test_p1b_malformed_legacy_jsonl_and_changed_part_never_deleted(self):
        """P1b: malformed JSONL lines must be counted, must prevent window n=0 completion, and
        must prevent legacy part deletion; a part changed after import must also be kept."""
        inv = self.root / "case-p1b"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        case = {"seeds": [{"value": "alice", "slug": "01_alice"}]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")

        # Folder 1: 1 valid JSONL row + 1 malformed line
        f_bad = ed / "seeds" / "01_alice" / "raw" / "app__bad"
        f_bad.mkdir(parents=True)
        (f_bad / "node.json").write_text('{"index": "app", "sourcetype": "app:bad"}', encoding="utf-8")
        part_bad = f_bad / "part-0001.jsonl"
        part_bad.write_text(
            json.dumps({"_time": "2026-12-10T10:00:00Z", "_raw": "user=alice ok", "index": "app", "sourcetype": "app:bad"})
            + "\n{not valid json\n",
            encoding="utf-8",
        )

        # Folder 2: clean JSONL imported once, then modified on disk before compaction
        f_mod = ed / "seeds" / "01_alice" / "raw" / "app__mod"
        f_mod.mkdir(parents=True)
        (f_mod / "node.json").write_text('{"index": "app", "sourcetype": "app:mod"}', encoding="utf-8")
        part_mod = f_mod / "part-0001.jsonl"
        part_mod.write_text(
            json.dumps({"_time": "2026-12-10T10:00:00Z", "_raw": "user=alice clean", "index": "app", "sourcetype": "app:mod"})
            + "\n",
            encoding="utf-8",
        )

        logs = []
        ms.ingest_legacy(ed, log=logs.append)
        self.assertTrue(any("malformed" in m for m in logs), logs)

        # Modify part_mod AFTER clean import
        part_mod.write_text(
            part_mod.read_text(encoding="utf-8")
            + json.dumps({"_time": "2026-12-10T11:00:00Z", "_raw": "user=alice appended", "index": "app", "sourcetype": "app:mod"})
            + "\n",
            encoding="utf-8",
        )

        sc.compact_legacy_entity_parts(ed, log=logs.append)
        self.assertTrue(part_bad.is_file(), "part file with malformed JSONL line must NOT be deleted!")
        self.assertTrue(part_mod.is_file(), "part file modified after import must NOT be deleted!")

    def test_p1d_per_run_parser_freshness_keeps_unknown_legacy_stale(self):
        """P1d: parser freshness is tracked per run; one refreshed run never hides a stale/unknown
        legacy run, and compaction never stamps unknown legacy runs as current."""
        inv = self.root / "case-p1d"
        ed = inv / "entities"
        run_legacy = "seeds/01_old/raw/app__old"
        run_fresh = "seeds/02_new/raw/app__new"
        (ed / run_legacy).mkdir(parents=True)
        (ed / run_fresh).mkdir(parents=True)
        (ed / run_legacy / "node.json").write_text('{"index": "app", "sourcetype": "app:old"}', encoding="utf-8")
        (ed / run_fresh / "node.json").write_text('{"index": "app", "sourcetype": "app:new"}', encoding="utf-8")
        case = {"seeds": [{"value": "alice", "slug": "02_new"}]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")

        # Pull ONLY run_fresh with current parsers
        sink = ms.RawSink(ed, ed / run_fresh, {"index": "app", "sourcetype": "app:new"}, case)
        try:
            sink.begin({"n": 1, "earliest": None, "latest": None})
            sink.rows([{"_time": "2026-12-10T10:00:00Z", "_raw": "INFO user=alice ok",
                        "index": "app", "sourcetype": "app:new", "host": "H1"}])
            sink.commit({"n": 1, "earliest": None, "latest": None}, 1)
        finally:
            sink.close()

        info = sc.inspect_investigation(inv)
        self.assertTrue(info["parsers_stale"])
        self.assertEqual(info["parser_status"]["unknown_runs"], [run_legacy])
        self.assertEqual(info["parser_status"]["current_runs"], [run_fresh])

        # Compaction must NOT stamp unknown legacy run as current!
        sc.compact_mapper_db(ed)
        info_after = sc.inspect_investigation(inv)
        self.assertTrue(info_after["parsers_stale"])
        self.assertEqual(info_after["parser_status"]["unknown_runs"], [run_legacy])

    def test_p1c_ingestion_keeps_all_kind_ex_and_newest_first_auth_raw(self):
        """Live ingestion must never drop kind_ex hours before detect.analyse runs, and must never
        strip auth raw during newest-first pulls before older failures arrive."""
        inv = self.root / "case-ingest"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        case = {"seeds": [{"value": "alice", "slug": "01_alice"}]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")
        f = ed / "seeds" / "01_alice" / "raw" / "win__sec"
        f.mkdir(parents=True)
        meta = {"index": "win", "sourcetype": "WinEventLog:Security"}

        base_t = 1765000800
        sink = ms.RawSink(ed, f, meta, case)
        try:
            sink.begin({"n": 1, "earliest": None, "latest": None})
            rows_newer = []
            for i in range(30):
                t = base_t + (i + 10) * 3600
                rows_newer.append({
                    "_time": str(t),
                    "_raw": _win_xml("4624", "alice", "192.0.2.5", pad=f"win1-{i}"),
                    "index": "win", "sourcetype": "WinEventLog:Security", "host": "SRV01",
                })
            sink.rows(rows_newer)
            sink.commit({"n": 1, "earliest": None, "latest": None}, len(rows_newer))
            sink.begin({"n": 2, "earliest": None, "latest": None})
            sink.rows([{
                "_time": str(base_t + 5 * 3600),
                "_raw": _win_xml("4625", "alice", "192.0.2.5", status="0xc000006a", pad="earlier-fail"),
                "index": "win", "sourcetype": "WinEventLog:Security", "host": "SRV01",
            }])
            sink.commit({"n": 2, "earliest": None, "latest": None}, 1)
        finally:
            sink.close()

        con = sqlite3.connect(str(ed / "mapper.db"))
        try:
            self.assertGreaterEqual(con.execute("SELECT count(*) FROM kind_ex").fetchone()[0], 30)
        finally:
            con.close()
        evs = list(auth_store.events(ed))
        self.assertEqual(len(evs), 31)
        self.assertTrue(all(e.get("raw") for e in evs))

    def test_auth_compaction_preserves_kerberos_and_auth_parity(self):
        inv = self.root / "case-auth"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/win__sec"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "win", "sourcetype": "WinEventLog:Security"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_t = 1765000000.0
            auth_lines = []

            def add_auth(idx, t, kind, acct, ip, res, raw, via="Kerberos"):
                kh = hashlib.blake2b(f"{idx}:{t}:{raw}".encode(), digest_size=12).hexdigest()
                ev = {
                    "t": t, "sourcetype": "WinEventLog:Security", "host": "SRV01.example.local",
                    "raw": raw, "kind": kind, "account": acct, "target": "SRV01.example.local",
                    "target_host": "SRV01.example.local", "src_ip": ip, "src_host": "",
                    "result": res, "code": "0x0" if res == "success" else "0xc000006a",
                    "meaning": "logon type 3" if res == "success" else "bad password",
                    "via": via, "os_user": "",
                }
                auth_lines.append((t, json.dumps([t, kh, ev])))

            for i in range(40):
                raw = _win_xml("4624", "alice", "192.0.2.5", pad=f"routine-{i}-" + ("p" * 800))
                add_auth(i, base_t + i * 1800, "logon", "alice", "192.0.2.5", "success", raw)
            add_auth(100, base_t + 1000, "logon", "bob", "192.0.2.9", "invalid credentials",
                     _win_xml("4625", "bob", "192.0.2.9", status="0xc000006a"))
            add_auth(101, base_t + 1060, "logon", "bob", "192.0.2.9", "invalid credentials",
                     _win_xml("4625", "bob", "192.0.2.9", status="0xc000006a"))
            add_auth(102, base_t + 1120, "logon", "bob", "192.0.2.9", "success",
                     _win_xml("4624", "bob", "192.0.2.9"))
            add_auth(103, base_t + 2000, "kerberos", "alice", "192.0.2.5", "success",
                     _win_xml("4769", "alice", "192.0.2.5", svc="MSSQLSvc/db01.example.local:1433", enc="0x17"),
                     via="MSSQLSvc/db01.example.local:1433 (0x17)")
            add_auth(104, base_t + 2500, "logon", "admin_ops", "192.0.2.5", "success",
                     _win_xml("4624", "admin_ops", "192.0.2.5", elevated="%%1842"))
            add_auth(105, base_t + 3000, "logon", "charlie", "198.51.100.42", "success",
                     _win_xml("4648", "charlie", "198.51.100.42"))

            auth_store._auth_blocks(con, run, auth_lines)
            con.commit()
        finally:
            con.close()

        pre_events = list(auth_store.events(ed))
        pre_auth = auth_report.analyse(pre_events)
        pre_kerb = kerberos.analyze_kerberos(ed)

        res = sc.compact_mapper_db(ed)
        self.assertGreater(res["auth_raw_stripped"], 30)
        self.assertFalse(res["failed"], res["reason"])

        post_events = list(auth_store.events(ed))
        self.assertEqual(len(post_events), len(pre_events))
        post_auth = auth_report.analyse(post_events)
        self.assertEqual(
            [(a["account"], a["attempts"], a["success"], a["invalid credentials"]) for a in post_auth["accounts"]],
            [(a["account"], a["attempts"], a["success"], a["invalid credentials"]) for a in pre_auth["accounts"]],
        )
        post_kerb = kerberos.analyze_kerberos(ed)
        for k in ("logon_4624", "logon_4625", "explicit_4648", "tgs_requests", "rc4_tickets",
                  "kerb_logons", "elevated_logons"):
            self.assertEqual(post_kerb["stats"][k], pre_kerb["stats"][k], f"kerberos stat mismatch on {k}")

    def test_idle_compaction_respects_active_jobs(self):
        from app.services import workbench as wb
        saved_root = wb.core.INV_ROOT
        self.addCleanup(lambda: setattr(wb.core, "INV_ROOT", saved_root))
        wb.core.INV_ROOT = self.root / "investigations"
        estimate = mock.patch.object(wb.compaction, "_idle_estimate", return_value={"needs_compaction": True})
        estimate.start()
        self.addCleanup(estimate.stop)
        inv = wb.core.INV_ROOT / "case-idle"
        nd = inv / "network" / "net-01"
        nd.mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case-idle", "name": "Idle Test"}), encoding="utf-8")
        req_bytes = b'{"site":"app.example.test","uri_path":"/login"}\n' * 200
        (nd / "requests.jsonl").write_bytes(req_bytes)
        _make_valid_net_derived(nd, source_sha256=hashlib.sha256(req_bytes).hexdigest())

        jd = inv / "jobs" / "job-active"
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps({"id": "job-active", "kind": "entities", "status": "queued"}),
                                     encoding="utf-8")
        self.assertFalse(wb.is_app_idle())
        self.assertEqual(wb.compact_idle_tick(), [])
        self.assertTrue((nd / "requests.jsonl").is_file())

        (jd / "job.json").write_text(json.dumps({"id": "job-active", "kind": "entities", "status": "done"}),
                                     encoding="utf-8")
        self.assertTrue(wb.is_app_idle())
        done = wb.compact_idle_tick()
        self.assertEqual(len(done), 1)
        self.assertFalse((nd / "requests.jsonl").exists())

    def test_report_and_credentials_table_byte_identical_before_and_after_compaction(self):
        """End-to-end losslessness proof: full incident_report.html, incident_report.md, and
        Credentials found table are byte-identical before and after compaction on a realistic
        synthetic investigation, with the safety copy removed after the real report check (auto_compact is on by
        default, the owner's choice)."""
        from voyager import voyager_settings
        from voyager.analyzers.incident import Incident

        self.assertTrue(voyager_settings.DEFAULTS.get("auto_compact"), "auto_compact defaults to on (owner's choice)")

        inv = self.root / "case-e2e"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        case = {"seeds": [
            {"value": "alice", "slug": "01_alice"},
            {"value": "198.51.100.77", "slug": "02_attacker"},
        ]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")

        base_hr = (1765000800 // 3600) * 3600

        s1_dir = ed / "seeds" / "01_alice" / "stage1"
        s1_dir.mkdir(parents=True)
        s1 = ms.Stage1Sink(ed, s1_dir)
        try:
            s1.begin({"n": 1, "earliest": None, "latest": None})
            s1_rows = []
            for i in range(50):
                t = base_hr + i * 3600
                cnt = 400 if i == 30 else 5
                s1_rows.append({"_time": str(t), "index": "app", "sourcetype": "app:log", "count": str(cnt)})
            s1.rows(s1_rows)
            s1.commit({"n": 1, "earliest": None, "latest": None}, len(s1_rows))
        finally:
            s1.close()

        app_dir = ed / "seeds" / "01_alice" / "raw" / "app__log"
        app_dir.mkdir(parents=True)
        app_meta = {"index": "app", "sourcetype": "app:log"}
        sink_app = ms.RawSink(ed, app_dir, app_meta, case)
        try:
            sink_app.begin({"n": 1, "earliest": None, "latest": None})
            app_rows = []
            for i in range(50):
                t = base_hr + i * 3600 + 30
                app_rows.append({
                    "_time": str(t),
                    "_raw": f"2026-12-10 00:00:00 INFO user=alice status=ok heartbeat seq={i} " + ("x" * 200),
                    "index": "app", "sourcetype": "app:log", "host": "APP01",
                })
            app_rows.append({
                "_time": str(base_hr + 30 * 3600 + 45),
                "_raw": '2026-12-10 06:00:45 INFO user=alice ip=198.51.100.77 cmd="curl -u alice:Summer2026! http://app.example.test/api?password=Winter2026!"',
                "index": "app", "sourcetype": "app:log", "host": "APP01",
            })
            app_rows.append({
                "_time": str(base_hr + 30 * 3600 + 90),
                "_raw": "2026-12-10 06:01:30 INFO user=alice host=APP01 powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                "index": "app", "sourcetype": "app:log", "host": "APP01",
            })
            sink_app.rows(app_rows)
            sink_app.commit({"n": 1, "earliest": None, "latest": None}, len(app_rows))
        finally:
            sink_app.close()
        (app_dir / "node.json").write_text(json.dumps(app_meta), encoding="utf-8")

        win_dir = ed / "seeds" / "02_attacker" / "raw" / "win__sec"
        win_dir.mkdir(parents=True)
        win_meta = {"index": "win", "sourcetype": "WinEventLog:Security"}
        sink_win = ms.RawSink(ed, win_dir, win_meta, case)
        try:
            sink_win.begin({"n": 1, "earliest": None, "latest": None})
            win_rows = []
            for i in range(40):
                t = base_hr + i * 3600 + 120
                win_rows.append({
                    "_time": str(t),
                    "_raw": _win_xml("4624", "alice", "192.0.2.5", pad=f"routine-win-{i}-" + ("q" * 700)),
                    "index": "win", "sourcetype": "WinEventLog:Security", "host": "SRV01.example.local",
                })
            bf_t = base_hr + 29 * 3600
            for j in range(12):
                win_rows.append({
                    "_time": str(bf_t + j * 15),
                    "_raw": _win_xml("4625", "bob", "198.51.100.77", status="0xc000006a", pad=f"bf-{j}"),
                    "index": "win", "sourcetype": "WinEventLog:Security", "host": "SRV01.example.local",
                })
            win_rows.append({
                "_time": str(bf_t + 200),
                "_raw": _win_xml("4624", "bob", "198.51.100.77", pad="post-bf-ok"),
                "index": "win", "sourcetype": "WinEventLog:Security", "host": "SRV01.example.local",
            })
            win_rows.append({
                "_time": str(bf_t + 260),
                "_raw": _win_xml("4769", "bob", "198.51.100.77", svc="MSSQLSvc/db01.example.local:1433", enc="0x17",
                                 pad="rc4-roast"),
                "index": "win", "sourcetype": "WinEventLog:Security", "host": "DC01.example.local",
            })
            sink_win.rows(win_rows)
            sink_win.commit({"n": 1, "earliest": None, "latest": None}, len(win_rows))
        finally:
            sink_win.close()
        (win_dir / "node.json").write_text(json.dumps(win_meta), encoding="utf-8")

        opts = {"entities_dir": ed, "title": "Synthetic E2E"}
        Incident().analyze(None, ed, opts)
        html_before = published.path(ed, "incident_report.html").read_bytes()
        md_before = published.path(ed, "incident_report.md").read_bytes()
        self.assertIn(b"<h2>Credentials found</h2>", html_before)
        self.assertIn(b"## Credentials found", md_before)

        comp = sc.compact_investigation(inv)
        self.assertGreater(comp["mapper"]["kind_ex_dropped"], 20)
        self.assertGreater(comp["mapper"]["auth_raw_stripped"], 25)
        self.assertFalse(comp["mapper"]["aborted"], comp["mapper"]["reason"])
        self.assertEqual(comp["mapper"]["method"], "incremental")     # stores pulls create give space back in place
        self.assertTrue(comp["mapper"]["undo_removed"])
        self.assertFalse((ed / "mapper.undo.db").exists())

        Incident().analyze(None, ed, opts)
        html_after = published.path(ed, "incident_report.html").read_bytes()
        md_after = published.path(ed, "incident_report.md").read_bytes()

        self.assertEqual(md_before, md_after, "incident_report.md changed after compaction!")
        self.assertEqual(html_before, html_after, "incident_report.html changed after compaction!")

    def test_rollback_copy_and_interrupt_recovery(self):
        """An error inside pruning triggers SQLite transactional ROLLBACK (restoring all rows
        without overwriting the file), and a leftover read-only safety backup is NEVER auto-restored
        over newer live commits."""
        inv = self.root / "case-rb"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_hr = (1765000800 // 3600) * 3600
            for i in range(30):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat ok seq={i} " + ("x" * 150)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 1, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig1", 30, hr, hr + 30 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig1", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # 1. Runtime failure inside BEGIN IMMEDIATE triggers SQLite ROLLBACK restoring all 30 kind_ex rows
        with mock.patch.object(sc.prune, "_compact_auth_blocks", side_effect=RuntimeError("simulated prune error")):
            res = sc.compact_mapper_db(ed)
        self.assertTrue(res["aborted"])
        self.assertTrue(res["rolled_back"])
        con = sqlite3.connect(str(db))
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM kind_ex").fetchone()[0], 30)
            # Commit a brand-new row while leftover read-only backup exists on disk
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"post_err_hit", run, 1765999950.0, "app", "app:log", "SRV05", "web.sqli", "must survive"),
            )
            con.commit()
        finally:
            con.close()

        # 2. A rolled-back round leaves nothing to review: its undo file is gone and nothing is pending.
        self.assertFalse(res["recovery_pending"])
        self.assertFalse((ed / "mapper.undo.db").exists())

        # 3. The next compaction succeeds and post_err_hit survives.
        res3 = sc.compact_mapper_db(ed)
        self.assertFalse(res3["aborted"], res3["reason"])
        self.assertFalse((ed / "mapper.undo.db").exists())
        con = sqlite3.connect(str(db))
        try:
            self.assertIsNotNone(con.execute("SELECT 1 FROM anom_hit WHERE h = ?", (b"post_err_hit",)).fetchone())
        finally:
            con.close()

    def test_truncated_download_window_never_marked_done(self):
        """Truncated Splunk windows (e.g. subsearch maxout truncation) must never be marked done."""
        class SpTrunc:
            def __init__(self):
                self.n = 0

            def create(self, *a, **k):
                self.n += 1
                return f"job.{self.n}"

            def job(self, sid):
                return {
                    "isDone": True, "resultCount": 50000, "eventCount": 50000,
                    "messages": [{"type": "WARN", "text": "Subsearch produced 50000 results, truncating to maxout 50000."}],
                }

            def control(self, sid, action, **kw):
                pass

            def find_jobs(self, marker):
                return []

        import argparse
        out_dir = self.root / "export-trunc"
        out_dir.mkdir()
        args = argparse.Namespace(
            query="index=app", out_dir=str(out_dir), earliest="2026-12-10T00:00:00",
            latest="2026-12-10T01:00:00", chunk="1h", max_chunk=None, grow=False,
            quota_mb=0, retry_failed=False, app="search", format="jsonl", search_level=None,
            mask=None, windows=None, max_jobs=1, job_ttl=600, poll=0, max_attempts=2,
            accept_incomplete=False, keep_jobs=False, page_size=100, no_pack=True, merge=False,
        )
        with mock.patch.object(se, "log", lambda m="": None), \
                mock.patch.object(se, "summarize", lambda *a, **k: None), \
                mock.patch.object(se, "keep_awake", lambda on: None):
            try:
                se.run(args, SpTrunc())
            except SystemExit:
                pass
        man = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(man["windows"][0]["state"], "failed")
        self.assertTrue(any("truncat" in n.lower() for n in man["windows"][0]["notes"]))

    def test_failed_report_recovery_bounded_retries_and_selective_preview(self):
        """Failed/cancelled report jobs do not block bounded automatic retries (max 2), never spin
        in a retry loop, and expose explicit manual retry + read-only selective parser preview."""
        from app.services import workbench as wb
        from voyager.analyzers import incident

        saved_root = wb.core.INV_ROOT
        self.addCleanup(lambda: setattr(wb.core, "INV_ROOT", saved_root))
        wb.core.INV_ROOT = self.root / "investigations"
        inv = wb.core.INV_ROOT / "case-rec"
        ed = inv / "entities"
        run_old = "seeds/01_alice/raw/app__log"
        (ed / run_old).mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case-rec", "name": "Recovery Test"}), encoding="utf-8")
        (ed / "case.json").write_text(json.dumps({"seeds": [{"value": "alice", "slug": "01_alice"}]}), encoding="utf-8")
        (ed / run_old / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
        con = sqlite3.connect(str(ed / "mapper.db"))
        try:
            con.executescript(ms.SCHEMA)
            con.execute("INSERT INTO pt VALUES (?,?,?,?,?)", (run_old, "", 10, 1765000000.0, 1765003600.0))
            con.commit()
        finally:
            con.close()

        # Selective parser refresh preview lists unknown/stale runs without retrieving anything
        pv = wb.parser_refresh_preview("case-rec")
        self.assertTrue(pv["parsers_stale"])
        self.assertEqual(pv["unknown_count"], 1)
        self.assertEqual(pv["recommended_seeds"], ["alice"])

        from voyager import updater
        cur_build = updater.running_version().get("sha") or ""
        build_meta = {"build": cur_build} if cur_build else {}
        # Seed 1 failed auto report job for current REPORT_VERSION -> refresh_report MUST still allow retry #2!
        j1 = inv / "jobs" / "rep-1"
        j1.mkdir(parents=True)
        (j1 / "job.json").write_text(json.dumps({
            "id": "rep-1", "kind": "report", "status": "failed", "error": "transient error",
            "meta": {"report": incident.REPORT_VERSION, **build_meta},
        }), encoding="utf-8")

        spawned = []
        with mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            jid2 = wb.refresh_report("case-rec", include_creds=False)
        self.assertIsNotNone(jid2, "single failed report job must not block bounded retry!")
        self.assertEqual(len(spawned), 1)

        # Mark attempt #2 failed as well -> bounded auto retry limit (2) reached: no infinite retry loop!
        (inv / "jobs" / jid2 / "job.json").write_text(json.dumps({
            "id": jid2, "kind": "report", "status": "failed", "error": "still failing",
            "meta": {"report": incident.REPORT_VERSION, **build_meta},
        }), encoding="utf-8")
        with mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            jid3 = wb.refresh_report("case-rec", include_creds=False)
        self.assertIsNone(jid3, "must stop auto-retrying after REPORT_AUTO_RETRIES!")

        rs = wb.report_status("case-rec")
        self.assertTrue(rs["needs_manual_retry"])
        self.assertEqual(rs["auto_failed"], 2)

        # Explicit manual retry recovers cleanly!
        with mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            jid_manual = wb.retry_report("case-rec")
        self.assertIsNotNone(jid_manual)
        self.assertEqual(len(spawned), 2)

    def test_concurrent_writer_commit_during_compaction_not_rolled_back(self):
        """Test (a): a second connection commits a row into an invariant-counted table while
        compaction runs. The committed row MUST survive and nothing may be file-rolled-back."""
        inv = self.root / "case-conc"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_hr = (1765000800 // 3600) * 3600
            for i in range(30):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat ok seq={i} " + ("x" * 150)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 1, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig1", 30, hr, hr + 30 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig1", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # Interleave a second connection committing a brand-new anom_hit right after backup/before commit,
        # AND another second connection committing a brand-new anom_hit right before VACUUM.
        real_ret = sc._return_space

        def _commit_before_vac(db_path, budget, **kw):
            c2 = sqlite3.connect(str(db_path), timeout=30)
            try:
                c2.execute(
                    "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                    (b"peer_before_vac", run, 1765999900.0, "app", "app:log", "SRV02", "web.sqli", "peer commit before vac"),
                )
                c2.commit()
            finally:
                c2.close()
            return real_ret(db_path, budget, **kw)

        import shutil as _shutil
        real_du = _shutil.disk_usage
        raced = []

        def _commit_before_tx(path_arg):
            got = real_du(path_arg)
            if not raced:
                raced.append(True)
                c2 = sqlite3.connect(str(db), timeout=30)
                try:
                    c2.execute(
                        "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                        (b"peer_after_backup", run, 1765999800.0, "app", "app:log", "SRV01", "web.sqli", "peer commit after backup"),
                    )
                    c2.commit()
                finally:
                    c2.close()
            return got

        with mock.patch("shutil.disk_usage", side_effect=_commit_before_tx), \
                mock.patch.object(sc.reclaim, "_return_space", side_effect=_commit_before_vac):
            res = sc.compact_mapper_db(ed)

        self.assertFalse(res.get("rolled_back"), "compaction must never file-rollback over concurrent commits!")
        self.assertFalse(res.get("aborted"), res.get("reason"))
        con = sqlite3.connect(str(db))
        try:
            hits = {r[0]: r[1] for r in con.execute("SELECT h, raw FROM anom_hit")}
            self.assertEqual(hits.get(b"peer_after_backup"), "peer commit after backup")
            self.assertEqual(hits.get(b"peer_before_vac"), "peer commit before vac")
        finally:
            con.close()

    def test_killed_child_mid_prune_and_mid_vacuum_preserves_atomicity_and_peer_commits(self):
        """Test (b): hard-killing a child process mid-prune and mid-VACUUM leaves either full old
        or full new state through SQLite's journal, and never loses peer commits on reopen/next run."""
        import subprocess
        inv = self.root / "case-kill"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_hr = (1765000800 // 3600) * 3600
            for i in range(30):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat ok seq={i} " + ("x" * 300)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 1, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig1", 30, hr, hr + 30 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig1", hr, ev_id))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"peer_init", run, 1765999700.0, "app", "app:log", "SRV01", "web.sqli", "initial peer commit"),
            )
            con.commit()
        finally:
            con.close()

        # 1. Kill child process right inside pruning (before COMMIT)
        script_prune = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from pathlib import Path\n"
            "from voyager import storage_compact as sc\n"
            "orig = sc.prune._compact_kind_ex\n"
            "def hook(*a, **k):\n"
            "    r = orig(*a, **k)\n"
            "    print('READY_PRUNE', flush=True)\n"
            "    time.sleep(30)\n"
            "    return r\n"
            "sc.prune._compact_kind_ex = hook\n"
            f"sc.compact_mapper_db(Path({str(ed)!r}))\n"
        )
        p1 = subprocess.Popen([sys.executable, "-c", script_prune], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = p1.stdout.readline().strip()
            self.assertEqual(line, "READY_PRUNE", p1.stderr.read() if not line else line)
            p1.kill()
        finally:
            p1.wait(timeout=10)
            p1.stdout.close()
            p1.stderr.close()

        # Peer connection commits a new row AFTER the crash!
        con = sqlite3.connect(str(db), timeout=30)
        try:
            self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
            # Uncommitted prune MUST have rolled back cleanly via SQLite's journal (all 30 kind_ex rows intact!)
            self.assertEqual(con.execute("SELECT count(*) FROM kind_ex").fetchone()[0], 30)
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"peer_after_prune_kill", run, 1765999750.0, "app", "app:log", "SRV02", "web.sqli", "after prune kill"),
            )
            con.commit()
        finally:
            con.close()

        # The killed round never committed: its undo holds nothing the store lacks, so the next compaction
        # removes it by itself instead of asking the owner, and is not blocked.
        self.assertTrue((ed / sc.UNDO_NAME).is_file())

        # 2. Kill child process right while space is returned (after prune committed)
        script_vac = (
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from pathlib import Path\n"
            "from voyager import storage_compact as sc\n"
            "orig = sc.reclaim._copy_back\n"
            "def hook(*a, **k):\n"
            "    print('READY_VACUUM', flush=True)\n"
            "    return orig(*a, **k)\n"
            "sc.reclaim._copy_back = hook\n"
            f"sc.compact_mapper_db(Path({str(ed)!r}))\n"
        )
        p2 = subprocess.Popen([sys.executable, "-c", script_vac], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = p2.stdout.readline().strip()
            self.assertEqual(line, "READY_VACUUM", p2.stderr.read() if not line else line)
            p2.kill()
        finally:
            p2.wait(timeout=10)
            p2.stdout.close()
            p2.stderr.close()

        # Peer connection commits another row AFTER the mid-VACUUM crash!
        con = sqlite3.connect(str(db), timeout=30)
        try:
            self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
            kex_cnt = con.execute("SELECT count(*) FROM kind_ex").fetchone()[0]
            self.assertIn(kex_cnt, (sc.MAX_KIND_EX_PER_SIG, 30))
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"peer_after_vac_kill", run, 1765999800.0, "app", "app:log", "SRV03", "web.sqli", "after vac kill"),
            )
            con.commit()
        finally:
            con.close()

        # Running compaction again MUST NOT wipe peer_after_prune_kill or peer_after_vac_kill!
        again = sc.compact_mapper_db(ed)
        self.assertFalse(again["failed"], again["reason"])
        self.assertFalse((ed / sc.UNDO_NAME).exists())
        con = sqlite3.connect(str(db), timeout=30)
        try:
            self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
            hits = {r[0] for r in con.execute("SELECT h FROM anom_hit")}
            self.assertIn(b"peer_init", hits)
            self.assertIn(b"peer_after_prune_kill", hits, "peer commit after prune crash was wiped!")
            self.assertIn(b"peer_after_vac_kill", hits, "peer commit after vacuum crash was wiped!")
        finally:
            con.close()

    def test_network_fail_closed_missing_sha_diverging_siblings_and_reconciled_counts(self):
        """Network compaction must fail closed when source_sha256 is missing, check EVERY present raw
        sibling (.gz and plain .jsonl), and reconcile attack.db counts/targets against raw requests."""
        import gzip
        inv = self.root / "case-net-strict"

        # 1. Otherwise valid derived artifacts, non-empty requests.jsonl, but MISSING source_sha256 -> MUST keep raw!
        nd_nosha = inv / "network" / "net-nosha"
        (nd_nosha / "export").mkdir(parents=True)
        req_bytes = b'{"site":"app.example.test","uri_path":"/login","count":5}\n' * 10
        (nd_nosha / "requests.jsonl").write_bytes(req_bytes)
        (nd_nosha / "export" / "part-0001.jsonl").write_text('{"_raw":"req"}\n', encoding="utf-8")
        _make_valid_net_derived(nd_nosha, source_sha256=None)
        self.assertFalse(sc._network_derived_covers_raw(nd_nosha))
        sc.compact_network_run(nd_nosha)
        self.assertTrue((nd_nosha / "requests.jsonl").is_file(), "raw requests deleted despite missing source_sha256!")
        self.assertTrue((nd_nosha / "export" / "part-0001.jsonl").is_file())

        # 2. Both requests.jsonl.gz (matching SHA) and requests.jsonl (diverging!) exist -> BOTH must survive!
        nd_div = inv / "network" / "net-diverge"
        nd_div.mkdir(parents=True)
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        with gzip.open(nd_div / "requests.jsonl.gz", "wb") as gz:
            gz.write(req_bytes)
        (nd_div / "requests.jsonl").write_bytes(b'{"site":"different.example.test","uri_path":"/other","count":9}\n')
        _make_valid_net_derived(nd_div, source_sha256=req_sha)
        self.assertFalse(sc._network_derived_covers_raw(nd_div))
        sc.compact_network_run(nd_div)
        self.assertTrue((nd_div / "requests.jsonl.gz").is_file(), "gz sibling deleted when plain sibling diverged!")
        self.assertTrue((nd_div / "requests.jsonl").is_file(), "plain sibling deleted when siblings diverged!")

        # 3. Valid SHA, but attack.db store counts / target do NOT reconcile with raw -> raw must survive!
        nd_badcnt = inv / "network" / "net-badcnt"
        nd_badcnt.mkdir(parents=True)
        other_bytes = b'{"site":"unmatched.example.test","uri_path":"/other","count":5}\n'
        (nd_badcnt / "requests.jsonl").write_bytes(other_bytes)
        _make_valid_net_derived(nd_badcnt, source_sha256=hashlib.sha256(other_bytes).hexdigest())
        self.assertFalse(sc._network_derived_covers_raw(nd_badcnt))
        sc.compact_network_run(nd_badcnt)
        self.assertTrue((nd_badcnt / "requests.jsonl").is_file(), "raw deleted despite target mismatch with attack.db!")

        # 4. Valid SHA and matching raw target, but attack.db store meta count disagrees with payload table -> reject!
        nd_badmeta = inv / "network" / "net-badmeta"
        nd_badmeta.mkdir(parents=True)
        (nd_badmeta / "requests.jsonl").write_bytes(req_bytes)
        _make_valid_net_derived(nd_badmeta, source_sha256=req_sha)
        con = sqlite3.connect(str(nd_badmeta / "attack.db"))
        try:
            con.execute("UPDATE meta SET value = ? WHERE key = 'store'",
                        (json.dumps({"version": 1, "payloads": 99, "groups": 1}),))
            con.commit()
        finally:
            con.close()
        self.assertFalse(sc._network_derived_covers_raw(nd_badmeta))
        sc.compact_network_run(nd_badmeta)
        self.assertTrue((nd_badmeta / "requests.jsonl").is_file())

    def test_anomalous_context_recomputed_inside_begin_immediate_protects_new_hit(self):
        """A concurrent writer committing a new anom_hit after compaction opens (before BEGIN IMMEDIATE)
        MUST have its anomalous hour protected when _anomalous_context runs inside BEGIN IMMEDIATE."""
        inv = self.root / "case-race-ctx"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        base_hr = (1765000800 // 3600) * 3600
        race_hr = base_hr + 25 * 3600
        con = sqlite3.connect(str(db))
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            for i in range(40):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 routine line seq={i} " + ("z" * 200)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 30, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-race", 40, hr, hr + 40 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-race", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # Commit a new anom_hit right during pre-tx disk_usage check (just before BEGIN IMMEDIATE acquires lock)
        import shutil as _shutil
        real_du = _shutil.disk_usage
        raced = []

        def _du_then_race_hit(path_arg):
            got = real_du(path_arg)
            if not raced:
                raced.append(True)
                c2 = sqlite3.connect(str(db), timeout=10)
                try:
                    c2.execute(
                        "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                        (b"race_hit_25", run, race_hr + 60, "app", "app:log", "SRV01", "web.sqli", "late anomaly hit"),
                    )
                    c2.commit()
                finally:
                    c2.close()
            return got

        with mock.patch("shutil.disk_usage", side_effect=_du_then_race_hit):
            res = sc.compact_mapper_db(ed)
        self.assertFalse(res["aborted"])
        con = sqlite3.connect(str(db))
        try:
            kept_hrs = {r[0] for r in con.execute("SELECT hr FROM kind_ex WHERE sig='sig-race'")}
            self.assertIn(race_hr, kept_hrs, "kind_ex at race_hr was pruned despite anom_hit committed before BEGIN IMMEDIATE!")
            self.assertIn(race_hr - 3600, kept_hrs)
            self.assertIn(race_hr + 3600, kept_hrs)
        finally:
            con.close()

    def test_proof_parity_mandatory_backup_and_no_space_aborts_prune(self):
        """Compaction must refuse to prune without room for a mandatory safety backup, roll back via SQLite
        if any protected kind_ex/auth proof disappears inside the transaction, and keep the backup whenever
        post-prune report/proof parity is uncertain."""
        inv = self.root / "case-proof-parity"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")

        db = ed / "mapper.db"
        base_hr = (1765000800 // 3600) * 3600
        anom_hr = base_hr + 20 * 3600
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            con.execute(
                "INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                (b"anom20", run, anom_hr + 10, "app", "app:log", "SRV01", "web.sqli", "protected anomaly"),
            )
            for i in range(40):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat seq={i} " + ("b" * 200)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 10, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-pp", 40, hr, hr + 40 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-pp", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # 1. Insufficient disk space for mandatory safety backup -> MUST abort before pruning anything!
        low_usage = mock.Mock(total=10**9, used=10**9 - 1024, free=1024)
        with mock.patch("shutil.disk_usage", return_value=low_usage):
            r_low = sc.compact_mapper_db(ed)
        self.assertTrue(r_low["aborted"])
        self.assertEqual(r_low["kind_ex_dropped"], 0)
        con = sqlite3.connect(str(db))
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM kind_ex").fetchone()[0], 40)
        finally:
            con.close()

        # 2. Protected proof row deleted inside transaction (table counts unaffected) -> proof parity rolls back!
        def _bad_prune(conn, tables, anom_hours, anom_windows, **kw):
            conn.execute("DELETE FROM kind_ex WHERE hr = ?", (anom_hr,))
            kw["state"]["kind_done"] = kw["state"]["orph_done"] = True
            return 1

        with mock.patch.object(sc.prune, "_compact_kind_ex", side_effect=_bad_prune):
            r_bad = sc.compact_mapper_db(ed)
        self.assertTrue(r_bad["aborted"])
        self.assertTrue(r_bad["rolled_back"])
        self.assertFalse((ed / sc.UNDO_NAME).exists(), "a rolled-back round leaves nothing to review")
        con = sqlite3.connect(str(db))
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM kind_ex WHERE hr = ?", (anom_hr,)).fetchone()[0], 1)
        finally:
            con.close()

        # 3. Report parity differs after commit -> the round is undone from its undo file, all 40 rows back.
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("sha-before", []), ("sha-after-diff", [])]):
            r_unc = sc.compact_mapper_db(ed)
        self.assertTrue(r_unc["failed"])
        self.assertTrue(r_unc["rolled_back"], r_unc["reason"])
        self.assertIn("parity", r_unc["reason"])
        con = sqlite3.connect(str(db))
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM kind_ex").fetchone()[0], 40)
        finally:
            con.close()

    def test_window_parsers_tracks_mixed_parser_versions_across_partial_resume(self):
        """A resumed run whose earlier windows used an older parser and later windows used the current
        parser MUST remain marked stale (with the stale windows identified)."""
        from voyager import families
        inv = self.root / "case-win-parsers"
        ed = inv / "entities"
        ed.mkdir(parents=True)
        case = {"seeds": [{"value": "alice", "slug": "01_alice"}]}
        (ed / "case.json").write_text(json.dumps(case), encoding="utf-8")
        folder = ed / "seeds" / "01_alice" / "raw" / "app__log"
        folder.mkdir(parents=True)
        meta = {"index": "app", "sourcetype": "app:log"}
        (folder / "node.json").write_text(json.dumps(meta), encoding="utf-8")

        cur = families.versions()
        old = dict(cur)
        first_fam = sorted(old)[0]
        old[first_fam] = max(0, int(old[first_fam]) - 1)

        # Window 1 pulled with OLD parser version
        with mock.patch.object(families, "versions", return_value=old):
            s1 = ms.RawSink(ed, folder, meta, case)
            try:
                s1.begin({"n": 1, "earliest": 1000, "latest": 2000})
                s1.rows([{"_time": "1500", "_raw": "2026-12-10 00:00:00 user=alice action=login w=1",
                          "index": "app", "sourcetype": "app:log", "host": "APP01"}])
                s1.commit({"n": 1, "earliest": 1000, "latest": 2000}, 1)
            finally:
                s1.close()

        # Window 2 resumed on the SAME run with CURRENT parser version
        s2 = ms.RawSink(ed, folder, meta, case)
        try:
            s2.begin({"n": 2, "earliest": 2000, "latest": 3000})
            s2.rows([{"_time": "2500", "_raw": "2026-12-10 01:00:00 user=alice action=login w=2",
                      "index": "app", "sourcetype": "app:log", "host": "APP01"}])
            s2.commit({"n": 2, "earliest": 2000, "latest": 3000}, 1)
        finally:
            s2.close()

        st = sc._parsers_status(ed)
        self.assertTrue(st["parsers_stale"], "mixed-version resumed run was falsely marked current!")
        self.assertIn("seeds/01_alice/raw/app__log", st["stale_runs"])
        row = next(r for r in st["runs"] if r["run"] == "seeds/01_alice/raw/app__log")
        self.assertEqual(row["status"], "stale")
        self.assertIn(1, row.get("stale_windows") or [])
        self.assertNotIn(2, row.get("stale_windows") or [])

    def test_network_no_requests_keeps_export_parts_and_unverified_analysis_json(self):
        """Every deleted network input must be proven covered: without a verified requests.jsonl(.gz),
        export/ parts and unverified analysis.json(.gz) MUST survive; mismatched export manifest counts
        must keep export/."""
        import gzip
        inv = self.root / "case-net-item5"

        # 5a. No requests file + export parts -> export/ MUST survive
        nd_exp = inv / "network" / "net-noreq-exp"
        (nd_exp / "export").mkdir(parents=True)
        (nd_exp / "export" / "part-0001.jsonl").write_text('{"site":"app.example.test","uri_path":"/login"}\n', encoding="utf-8")
        (nd_exp / "export" / "manifest.json").write_text(json.dumps({
            "version": 1, "windows": [{"n": 1, "state": "done", "records": 1}],
        }), encoding="utf-8")
        _make_valid_net_derived(nd_exp, source_sha256="a" * 64)
        sc.compact_network_run(nd_exp)
        self.assertTrue((nd_exp / "export" / "part-0001.jsonl").is_file(),
                        "export/ deleted when no requests file was present!")

        # 5b. No requests file + analysis.json(.gz) with no recorded source hash -> MUST survive
        nd_ana = inv / "network" / "net-noreq-ana"
        nd_ana.mkdir(parents=True)
        ana_payload = json.dumps({"meta": {}, "units": [{"unit_id": "u1"}]}).encode("utf-8")
        (nd_ana / "analysis.json").write_bytes(ana_payload)
        with gzip.open(nd_ana / "analysis.json.gz", "wb") as gz:
            gz.write(ana_payload)
        _make_valid_net_derived(nd_ana, source_sha256=None)
        sc.compact_network_run(nd_ana)
        self.assertTrue((nd_ana / "analysis.json").is_file(),
                        "analysis.json deleted without recorded source hash!")
        self.assertTrue((nd_ana / "analysis.json.gz").is_file(),
                        "analysis.json.gz deleted without recorded source hash!")

        # 5c. Present requests file with matching SHA, but export/manifest.json record count disagrees -> keep export/
        nd_badman = inv / "network" / "net-badman"
        (nd_badman / "export").mkdir(parents=True)
        req_bytes = b'{"site":"app.example.test","uri_path":"/login","count":5}\n' * 10
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        (nd_badman / "requests.jsonl").write_bytes(req_bytes)
        (nd_badman / "export" / "part-0001.jsonl").write_text('{"_raw":"req"}\n', encoding="utf-8")
        (nd_badman / "export" / "manifest.json").write_text(json.dumps({
            "version": 1, "windows": [{"n": 1, "state": "done", "records": 999}],
        }), encoding="utf-8")
        _make_valid_net_derived(nd_badman, source_sha256=req_sha)
        sc.compact_network_run(nd_badman)
        self.assertTrue((nd_badman / "export" / "part-0001.jsonl").is_file(),
                        "export/ deleted despite manifest record count mismatch!")

    def test_backup_taken_inside_begin_immediate_transaction(self):
        """Safety backup must be taken AFTER BEGIN IMMEDIATE so no routine example committed
        in the pre-transaction gap can be pruned without being captured in mapper.backup.db."""
        inv = self.root / "case-bkp-tx"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
        db = ed / "mapper.db"
        base_hr = (1765000800 // 3600) * 3600
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            for i in range(20):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 routine seq={i} " + ("m" * 100)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 5, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-b", 20, hr, hr + 20 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-b", hr, ev_id))
            con.commit()
        finally:
            con.close()

        in_tx_seen = []
        real_undo = sc._Undo

        def _spy_undo(path, src, db_id, round_id):
            in_tx_seen.append(bool(src.in_transaction))
            return real_undo(path, src, db_id, round_id)

        with mock.patch.object(sc.recovery, "_Undo", side_effect=_spy_undo):
            res = sc.compact_mapper_db(ed)
        self.assertFalse(res["aborted"], res["reason"])
        self.assertTrue(in_tx_seen)
        self.assertTrue(all(in_tx_seen), "an undo was started outside BEGIN IMMEDIATE!")

    def test_retained_backup_refuses_retry_preserves_sha256_and_surfaces_failure_to_job_and_ui(self):
        """A parity/proof/quick_check failure must set aborted=True & failed=True with a clear reason,
        keep mapper.backup.db, fail the CLI compaction job (non-zero exit), refuse retries while preserving
        mapper.backup.db byte-for-byte (same SHA-256), and surface the reason on the UI storage & compact endpoints."""
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from app.services import workbench as wb
        from voyager import voyager_settings as vs

        inv = self.root / "case-rec-hold"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
        db = ed / "mapper.db"
        base_hr = (1765000800 // 3600) * 3600
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            for i in range(40):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 routine seq={i} " + ("r" * 200)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 10, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-hold", 40, hr, hr + 40 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-hold", hr, ev_id))
            con.commit()
        finally:
            con.close()

        # 1. Force report-parity mismatch whose automatic undo fails -> MUST set aborted=True, failed=True,
        #    keep the undo file, and record the reason!
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("sha-before", []), ("sha-after-diff", [])]), \
                mock.patch.object(sc.recovery, "_apply_undo", side_effect=sqlite3.OperationalError("disk I/O error")):
            r1 = sc.compact_investigation(inv)
        self.assertTrue(r1["mapper"]["aborted"], "parity mismatch must mark mapper aborted=True")
        self.assertTrue(r1["mapper"].get("failed"), "parity mismatch must mark mapper failed=True")
        self.assertTrue(r1.get("failed"), "top-level compact_investigation must surface failed=True")
        self.assertIn("parity", str(r1.get("reason") or "").lower())
        backup = ed / sc.UNDO_NAME
        self.assertTrue(backup.is_file())
        sha_before = hashlib.sha256(backup.read_bytes()).hexdigest()

        # 2. Retry via API & CLI job -> MUST refuse to prune, preserve backup byte-for-byte, return CLI exit code 1!
        r2 = sc.compact_investigation(inv)
        self.assertTrue(r2["mapper"]["aborted"])
        self.assertTrue(r2["mapper"].get("failed"))
        self.assertEqual(r2["mapper"].get("kind_ex_dropped", 0), 0)
        self.assertEqual(r2["mapper"].get("auth_raw_stripped", 0), 0)
        self.assertIn("recovery copy", str(r2.get("reason") or "").lower())
        self.assertEqual(hashlib.sha256(backup.read_bytes()).hexdigest(), sha_before,
                         "retained mapper.backup.db was altered or overwritten on retry!")

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = sc.main(["compact", str(inv)])
        self.assertNotEqual(rc, 0, "compaction CLI job must exit non-zero when compaction fails/is blocked!")
        cli_json = json.loads(buf_out.getvalue())
        self.assertTrue(cli_json.get("failed"))
        self.assertIn("recovery copy", str(cli_json.get("reason") or "").lower())
        self.assertEqual(hashlib.sha256(backup.read_bytes()).hexdigest(), sha_before)

        # 3. UI storage status endpoint & start_compact endpoint (both service and Flask HTTP routes)
        #    surface recovery_pending + reason text to the page.
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        orig_paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        try:
            flask_app = create_app(data_dir=str(self.root / "flask-data"))
            client = flask_app.test_client()
            client.environ_base["HTTP_X_VOYAGER_TOKEN"] = flask_app.config["VOYAGER_TOKEN"]
            with mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                    mock.patch.object(wb.jobs, "_inv_busy", return_value=False), \
                    mock.patch.object(vs, "load", return_value={"auto_compact": True}):
                info = wb.storage_info("case-rec-hold")
                self.assertTrue(info.get("recovery_pending"))
                self.assertTrue(info.get("compact_failed"))
                self.assertFalse(info.get("needs_compaction"))
                self.assertIn("recovery copy", str(info.get("recovery_reason") or "").lower())
                self.assertIn("parity", str(info.get("recovery_reason") or "").lower())

                resp_storage = client.get("/api/inv/case-rec-hold/storage")
                self.assertEqual(resp_storage.status_code, 200)
                s_body = resp_storage.get_json()
                self.assertTrue(s_body.get("recovery_pending"))
                self.assertTrue(s_body.get("compact_failed"))
                self.assertIn("recovery copy", str(s_body.get("recovery_reason") or "").lower())
                self.assertIn("parity", str(s_body.get("recovery_reason") or "").lower())

                resp_compact = client.post("/api/inv/case-rec-hold/compact", json={})
                self.assertEqual(resp_compact.status_code, 409)
                c_body = resp_compact.get_json()
                self.assertEqual(c_body.get("status"), "error")
                self.assertIn("recovery copy", str(c_body.get("message") or "").lower())
                self.assertIn("parity", str(c_body.get("message") or "").lower())
                self.assertEqual(hashlib.sha256(backup.read_bytes()).hexdigest(), sha_before)
        finally:
            _db.DB_PATH, _sess.COOKIE_DIR = orig_paths

    def test_network_compaction_keeps_slices_and_export_even_with_verified_requests(self):
        """Verified requests.jsonl may be compacted, but unmatched slice files and unlisted or changed
        export parts MUST survive untouched. The export never finished (a window is not done), so this is not an
        export-era run to convert: its export/ is left as it is."""
        inv = self.root / "case-net-keep-dirs"
        nd = inv / "network" / "net-dirs"
        (nd / "export").mkdir(parents=True)
        (nd / "slices").mkdir(parents=True)
        req_bytes = b'{"site":"app.example.test","uri_path":"/login","count":5}\n' * 10
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        (nd / "requests.jsonl").write_bytes(req_bytes)
        (nd / "export" / "part-0001.jsonl").write_text('{"changed":"content"}\n', encoding="utf-8")
        (nd / "export" / "extra-unlisted.jsonl").write_text('{"unlisted":"part"}\n', encoding="utf-8")
        (nd / "export" / "manifest.json").write_text(json.dumps({
            "version": 1, "windows": [{"n": 1, "state": "done", "records": 10}, {"n": 2, "state": "running"}],
        }), encoding="utf-8")
        (nd / "slices" / "unmatched-slice.jsonl").write_text('{"slice":"unverified"}\n', encoding="utf-8")
        _make_valid_net_derived(nd, source_sha256=req_sha)

        from voyager import network_stream
        self.assertFalse(network_stream.export_run(nd))
        sc.compact_network_run(nd)
        self.assertFalse((nd / "requests.jsonl").exists(), "verified requests.jsonl should still compact")
        self.assertTrue((nd / "slices" / "unmatched-slice.jsonl").is_file(), "unmatched slice file was deleted!")
        self.assertTrue((nd / "export" / "extra-unlisted.jsonl").is_file(), "unlisted export part was deleted!")
        self.assertTrue((nd / "export" / "part-0001.jsonl").is_file(), "changed export part was deleted!")

    def test_overlapping_compaction_calls_preserve_first_backup_and_block_second(self):
        """Two overlapping compaction calls (same process threads AND second OS process) must never
        let the second call clobber the first call's backup: the second returns busy/blocked immediately
        and the first call's backup survives byte-for-byte."""
        import subprocess
        import threading
        from voyager import mapper_store as ms
        from voyager.analyzers.auth import store as auth_store

        inv = self.root / "case-overlap"
        ed = inv / "entities"
        run = "seeds/01_alice/raw/app__log"
        (ed / run).mkdir(parents=True)
        (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
            base_hr = (1765000800 // 3600) * 3600
            for i in range(40):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 heartbeat ok seq={i} " + ("x" * 150)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 1, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-ov", 40, hr, hr + 40 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-ov", hr, ev_id))
            con.commit()
        finally:
            con.close()

        call1_ready = threading.Event()
        allow_call1_finish = threading.Event()
        first_sha_holder = []
        res1_holder = []
        undo = ed / sc.UNDO_NAME
        calls = []

        def _paused_parity(ed_arg, errors=None, memo=None, *, phase=""):  # _report_parity_digest's signature
            calls.append(1)
            if len(calls) == 1:
                return ("sha-a", [])
            # The round has committed with its undo on disk; hold here while the overlapping calls run.
            if undo.is_file():
                first_sha_holder.append(hashlib.sha256(undo.read_bytes()).hexdigest())
            call1_ready.set()
            allow_call1_finish.wait(timeout=15)
            return ("sha-b-diff", [])

        def _run_call1():
            with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=_paused_parity),                     mock.patch.object(sc.recovery, "_apply_undo", side_effect=sqlite3.OperationalError("disk I/O error")):
                res1_holder.append(sc.compact_mapper_db(ed))

        t1 = threading.Thread(target=_run_call1)
        t1.start()
        self.assertTrue(call1_ready.wait(timeout=10), "call 1 did not reach barrier")
        self.assertEqual(len(first_sha_holder), 1, "call 1 did not keep its undo file before checking parity")
        sha_first = first_sha_holder[0]

        try:
            # Overlapping call 2a (in-process thread via direct compact_mapper_db) -> busy/blocked immediately
            res2 = sc.compact_mapper_db(ed)
            self.assertTrue(res2["aborted"], "overlapping compact_mapper_db must abort")
            self.assertTrue(res2.get("failed"), "overlapping compact_mapper_db must report failed=True")
            self.assertTrue(res2.get("busy"), "overlapping compact_mapper_db must report busy=True")
            self.assertEqual(hashlib.sha256(undo.read_bytes()).hexdigest(), sha_first,
                             "overlapping in-process call altered call 1's undo!")

            # Overlapping call 2b (separate OS process via CLI) -> busy/blocked immediately via OS file lock
            proc = subprocess.run(
                [sys.executable, "-m", "voyager.storage_compact", "compact", str(inv)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0, "overlapping CLI process must exit non-zero when lock is held")
            cli_res = json.loads(proc.stdout)
            self.assertTrue(cli_res.get("aborted"))
            self.assertTrue(cli_res.get("failed"))
            self.assertTrue(cli_res.get("busy"), f"expected busy=True from OS lock, got: {cli_res}")
            self.assertEqual(hashlib.sha256(undo.read_bytes()).hexdigest(), sha_first,
                             "overlapping OS process altered call 1's undo!")
        finally:
            allow_call1_finish.set()
            t1.join(timeout=15)

        self.assertEqual(len(res1_holder), 1)
        self.assertTrue(res1_holder[0]["aborted"])
        self.assertTrue(res1_holder[0]["failed"])
        self.assertTrue(undo.is_file())
        self.assertEqual(hashlib.sha256(undo.read_bytes()).hexdigest(), sha_first,
                         "first call's undo did not survive byte-for-byte!")

        # A new undo must ALSO refuse to clobber an existing undo file
        con_ro = sqlite3.connect(str(db))
        try:
            with self.assertRaises(FileExistsError):
                sc._Undo(undo, con_ro, "id", "round")
        finally:
            con_ro.close()
        self.assertEqual(hashlib.sha256(undo.read_bytes()).hexdigest(), sha_first)

    def test_blocked_retry_on_mixed_investigation_preserves_entire_tree(self):
        """A blocked retry when mapper.backup.db exists MUST refuse the WHOLE investigation before
        network or legacy-part compaction runs (both when mapper.db exists AND when mapper.db is absent),
        leaving every single file in the investigation tree byte-for-byte unchanged."""
        from voyager import mapper_store as ms

        def _tree_hashes(root: Path) -> dict[str, str]:
            out = {}
            for p in sorted(root.rglob("*")):
                if p.is_file() and p.name != "compact.lock":
                    out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
            return out

        for case_name, include_mapper_db in (("case-mixed-with-db", True), ("case-mixed-no-db", False)):
            inv = self.root / case_name
            ed = inv / "entities"
            nd = inv / "network" / "net-01"
            raw_dir = ed / "seeds" / "01_alice" / "raw" / "app__log"
            nd.mkdir(parents=True)
            raw_dir.mkdir(parents=True)

            # 1. Verified network run that WOULD delete requests.jsonl if network pass ran
            req_bytes = b'{"site":"app.example.test","uri_path":"/login","count":5}\n' * 10
            req_sha = hashlib.sha256(req_bytes).hexdigest()
            (nd / "requests.jsonl").write_bytes(req_bytes)
            _make_valid_net_derived(nd, source_sha256=req_sha)

            # 2. Legacy entity part file that WOULD be ingested & deleted if legacy pass ran
            (raw_dir / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
            (raw_dir / "manifest.json").write_text(json.dumps({
                "version": 1, "windows": [{"n": 1, "state": "done", "records": 2}],
            }), encoding="utf-8")
            (raw_dir / "part-0001.jsonl").write_text(
                '{"_time":"1765000800","_raw":"2026-12-10 00:00:00 ok user=alice"}\n'
                '{"_time":"1765000801","_raw":"2026-12-10 00:00:01 ok user=bob"}\n',
                encoding="utf-8",
            )
            if include_mapper_db:
                ms.ingest_legacy(ed)
                self.assertTrue((ed / "mapper.db").is_file())

            # 3. Retained recovery backup copy
            (ed / "mapper.backup.db").write_bytes(b"SQLite retained recovery snapshot payload")
            (ed / "mapper.backup.reason.txt").write_text("report/credentials parity mismatch", encoding="utf-8")

            before_tree = _tree_hashes(inv)
            res = sc.compact_investigation(inv)
            after_tree = _tree_hashes(inv)

            self.assertTrue(res["aborted"], f"{case_name}: must abort whole investigation")
            self.assertTrue(res["failed"], f"{case_name}: must report failed=True")
            self.assertTrue(res["recovery_pending"], f"{case_name}: must report recovery_pending=True")
            self.assertIn("recovery copy", str(res.get("reason") or "").lower())
            self.assertEqual(res.get("network"), [], f"{case_name}: network pass must not run while blocked")
            self.assertEqual((res.get("legacy_parts") or {}).get("removed_files", 0), 0,
                             f"{case_name}: legacy parts pass must not run while blocked")
            self.assertEqual(after_tree, before_tree,
                             f"{case_name}: blocked retry mutated files in the investigation tree!")

    def test_network_only_investigation_does_not_create_entities_and_blocks_overlapping_direct_call(self):
        """A network-only investigation (no entities/ folder) must never have entities/ created by
        compaction locking, AND an overlapping direct compact_network_run call must return busy."""
        import threading

        inv = self.root / "case-net-only"
        nd = inv / "network" / "net-only-1"
        nd.mkdir(parents=True)
        req_bytes = b'{"site":"app.example.test","uri_path":"/login","count":5}\n' * 10
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        (nd / "requests.jsonl").write_bytes(req_bytes)
        _make_valid_net_derived(nd, source_sha256=req_sha)
        self.assertFalse((inv / "entities").exists())

        ready = threading.Event()
        release = threading.Event()
        real_rem = sc._network_removable_inputs
        res1_holder = []

        def _paused_rem(d):
            ready.set()
            release.wait(timeout=15)
            return real_rem(d)

        def _run1():
            with mock.patch.object(sc.network, "_network_removable_inputs", side_effect=_paused_rem):
                res1_holder.append(sc.compact_network_run(nd))

        t1 = threading.Thread(target=_run1)
        t1.start()
        self.assertTrue(ready.wait(timeout=10), "first compact_network_run did not reach barrier")
        try:
            res2 = sc.compact_network_run(nd)
            self.assertTrue(res2.get("aborted"), f"overlapping direct compact_network_run must abort: {res2}")
            self.assertTrue(res2.get("failed"), f"overlapping direct compact_network_run must fail: {res2}")
            self.assertTrue(res2.get("busy"), f"overlapping direct compact_network_run must report busy: {res2}")
        finally:
            release.set()
            t1.join(timeout=15)

        self.assertEqual(len(res1_holder), 1)
        self.assertFalse(res1_holder[0].get("aborted"))
        self.assertFalse((nd / "requests.jsonl").exists())
        self.assertFalse((inv / "entities").exists(), "compaction must not create entities/ in a network-only investigation!")


if __name__ == "__main__":
    unittest.main()
