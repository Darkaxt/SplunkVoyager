"""Concurrency, WAL-mode, caching and ETag tests for shared SQLite stores and polling routes."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from voyager import mapper_store as ms
from voyager.analyzers.auth import store as auth_store
from voyager.analyzers.incident import workspace
from voyager.sources.store import SourcesStore


class MapperAndWorkspaceReadConcurrencyTest(unittest.TestCase):
    """Readers of mapper.db must never block when a writer holds BEGIN IMMEDIATE (WAL mode)."""

    def test_readers_do_not_block_under_active_write_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            ed.mkdir()
            db = ms.path(ed)
            # Create a WAL-mode mapper.db with workspace snapshot, stage-1 and auth tables
            writer = sqlite3.connect(db, isolation_level=None, timeout=10)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.executescript(ms.SCHEMA)
                writer.executescript(workspace.SCHEMA)
                writer.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT, n INTEGER, earliest REAL, "
                               "latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
                auth_store.create(writer)
                writer.execute("INSERT INTO s1 VALUES ('seeds/01_alice/stage1', 'ix1', 'st1', 1700000000, 'count', 42)")
                writer.execute("INSERT INTO pt VALUES ('seeds/01_alice/raw/ix1__st1', '', 7, 1700000000, 1700000100)")
                snap = {"written": 12345.0, "episodes": [{"id": "E1", "key": "k|s|1"}], "keys": ["alice"]}
                writer.execute("INSERT INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),))
                writer.execute("INSERT INTO ws_snapshot VALUES ('creds_clear', ?)", (json.dumps([{"ref": "C1"}]),))
                writer.execute("INSERT INTO ws_snapshot VALUES ('report_html', ?)", ("<p>ok</p>",))
                writer.execute("INSERT INTO ws_baseline VALUES ('k|s|1', 100.0)")

                # Hold an active write lock just like WindowSink.begin() does during a Splunk window pull
                writer.execute("BEGIN IMMEDIATE")
                writer.execute("INSERT INTO s1 VALUES ('seeds/02_bob/stage1', 'ix1', 'st1', 1700000000, 'count', 9)")

                t0 = time.monotonic()
                got_snap = workspace.read(ed, timeout=1.0)
                got_creds = workspace.read_creds(ed, timeout=1.0)
                got_rep = workspace.read_report(ed, timeout=1.0)
                got_s1 = ms.stage1(ed, "seeds/01_alice/stage1", "count")
                rd = ms.Reader(ed)
                try:
                    got_pt = rd.pull("seeds/01_alice/raw/ix1__st1", "")
                finally:
                    rd.close()
                got_auth_stats = auth_store.stats(ed)
                got_auth_evs = list(auth_store.events(ed))
                got_has_auth = ms.has_auth(ed)
                elapsed = time.monotonic() - t0

                writer.execute("COMMIT")
            finally:
                writer.close()

            self.assertLess(elapsed, 1.5, f"Read-only queries stalled {elapsed:.2f}s behind BEGIN IMMEDIATE")
            self.assertEqual(got_snap["keys"], ["alice"])
            self.assertTrue(got_snap["episodes"][0]["marked"])
            self.assertEqual(got_creds, [{"ref": "C1"}])
            self.assertEqual(got_rep, "<p>ok</p>")
            self.assertEqual(got_s1[("ix1", "st1")]["count"], 42)
            self.assertEqual(got_pt["nev"], 7)
            self.assertIn("coverage", got_auth_stats)
            self.assertEqual(got_auth_evs, [])
            self.assertFalse(got_has_auth)

    def test_readers_handle_empty_mapper_db_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            ed.mkdir()
            sqlite3.connect(ms.path(ed)).close()
            self.assertIsNone(workspace.read(ed))
            self.assertEqual(workspace.read_creds(ed), [])
            self.assertIsNone(workspace.read_report(ed))
            self.assertEqual(ms.stage1(ed, "seeds/01_x/stage1"), {})
            self.assertFalse(ms.has_auth(ed))
            self.assertEqual(list(auth_store.events(ed)), [])
            self.assertEqual(auth_store.stats(ed), {"coverage": {}})
            self.assertEqual(auth_store.samples(ed), ([], []))
            rd = ms.Reader(ed)
            try:
                self.assertIsNone(rd.pull("r", ""))
                self.assertEqual(rd.events("r"), 0)
                self.assertEqual(rd.entities("r", ""), [])
                self.assertEqual(rd.co("r", ""), [])
            finally:
                rd.close()


class SourcesStoreWalTest(unittest.TestCase):
    def test_sources_store_uses_wal_and_allows_concurrent_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sources.db"
            st1 = SourcesStore(p)
            try:
                mode = st1.db.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(str(mode).lower(), "wal")
                ps = st1.pseudonym("sourcetype", "example:log")

                # Hold an uncommitted write transaction on st1; st2 should still open and read immediately
                st1.db.execute("BEGIN IMMEDIATE")
                st1.db.execute("INSERT OR IGNORE INTO names VALUES ('st-pending', 'sourcetype', 'example:other')")

                t0 = time.monotonic()
                st2 = SourcesStore(p)
                try:
                    got = st2.name_of(ps)
                finally:
                    st2.close()
                elapsed = time.monotonic() - t0
                st1.db.commit()
            finally:
                st1.close()

            self.assertLess(elapsed, 1.5)
            self.assertEqual(got, ("sourcetype", "example:log"))


class PollingCacheAndEtagTest(unittest.TestCase):
    def test_seed_stats_and_suggested_entities_cache_and_lock_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "inv1"
            ed = d / "entities"
            ed.mkdir(parents=True)
            (ed / "case.json").write_text(json.dumps({
                "seeds": [{"value": "alice", "slug": "01_alice", "done": True}]
            }), encoding="utf-8")
            con = sqlite3.connect(ms.path(ed))
            con.executescript(ms.SCHEMA)
            con.executescript(workspace.SCHEMA)
            con.execute("INSERT INTO s1 VALUES ('seeds/01_alice/stage1', 'ix', 'st', 1700000000, 'count', 15)")
            snap = {
                "written": 1.0,
                "episodes": [],
                "http_analysis": {"items": [{
                    "stage": "exploitation", "category_label": "SQLi",
                    "requests": 12, "origin": "http", "source_ips": ["198.51.100.77"],
                }]},
            }
            con.execute("INSERT INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),))
            con.commit()
            con.close()

            seeds = [{"value": "alice", "slug": "01_alice", "done": True}]
            s1 = wb._seed_stats(ed, seeds)
            self.assertEqual(s1, {"alice": (15, 1)})
            sug1 = wb.suggested_entities(d)
            self.assertEqual([x["value"] for x in sug1], ["198.51.100.77"])

            # Second call with unchanged files hits cache (even if sqlite3.connect would fail)
            with mock.patch("sqlite3.connect", side_effect=AssertionError("should have used cache")):
                self.assertEqual(wb._seed_stats(ed, seeds), {"alice": (15, 1)})
                self.assertEqual([x["value"] for x in wb.suggested_entities(d)], ["198.51.100.77"])

            # If a file changes while the DB is transiently locked, fall back to last cached value
            (ed / "case.json").write_text(json.dumps({
                "seeds": [{"value": "alice", "slug": "01_alice", "done": True},
                          {"value": "bob", "slug": "02_bob", "done": True}]
            }), encoding="utf-8")
            with mock.patch("voyager.analyzers.incident.workspace.read",
                            side_effect=sqlite3.OperationalError("database is locked")):
                sug_fb = wb.suggested_entities(d)
            self.assertEqual([x["value"] for x in sug_fb], ["198.51.100.77"])

    def test_workspace_etag_304_and_api_skips_preferred_user_lookup(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        saved = (_db.DB_PATH, _sess.COOKIE_DIR, wb.core.INV_ROOT)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                wb.core.INV_ROOT = root / "investigations"
                slug = "inv-etag"
                d = wb.core.INV_ROOT / slug
                ed = d / "entities"
                (d / "jobs").mkdir(parents=True)
                ed.mkdir(parents=True)
                (d / "investigation.json").write_text(json.dumps({
                    "slug": slug, "name": "ETag Test", "earliest": "-24h", "latest": "now",
                }), encoding="utf-8")
                con = workspace._connect(ed, create=True)
                try:
                    with con:
                        snap = {"written": 1.0, "episodes": [{"id": "E1", "key": "r|s|1"}], "keys": ["alice"]}
                        con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),))
                        con.execute("INSERT INTO ws_snapshot VALUES ('generation','one')")
                finally:
                    con.close()

                app = create_app(data_dir=str(root / "data"))
                tok = app.config["VOYAGER_TOKEN"]
                client = app.test_client()
                hdr = {"X-Voyager-Token": tok}

                with mock.patch("app.routes.workbench.load_preferred_user") as lp:
                    r1 = client.get(f"/api/inv/{slug}/workspace", headers=hdr)
                    self.assertEqual(r1.status_code, 200)
                    etag = r1.headers.get("ETag")
                    self.assertTrue(etag)
                    self.assertEqual(lp.call_count, 0)

                    # A pull writes to the same database but did not change the snapshot.
                    with sqlite3.connect(ed / "mapper.db") as writer:
                        writer.execute("CREATE TABLE unrelated(n)")
                    writer.close()
                    with mock.patch("voyager.analyzers.incident.workspace.read",
                                    side_effect=AssertionError("304 must not read the snapshot")):
                        r2 = client.get(f"/api/inv/{slug}/workspace", headers={**hdr, "If-None-Match": etag})
                    self.assertEqual(r2.status_code, 304)
                    self.assertEqual(lp.call_count, 0)

                    # Marking a baseline episode invalidates the ETag
                    r3 = client.post(f"/api/inv/{slug}/workspace/baseline",
                                     json={"key": "r|s|1", "on": True}, headers=hdr)
                    self.assertEqual(r3.status_code, 200)
                    r4 = client.get(f"/api/inv/{slug}/workspace", headers={**hdr, "If-None-Match": etag})
                    self.assertEqual(r4.status_code, 200)
                    self.assertTrue(r4.get_json()["episodes"][0]["marked"])
        finally:
            _db.DB_PATH, _sess.COOKIE_DIR, wb.core.INV_ROOT = saved

    def test_async_startup_does_not_block_create_app(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        saved = (_db.DB_PATH, _sess.COOKIE_DIR)
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def slow_restore():
            started.set()
            release.wait(2.0)

        def finish_recover():
            finished.set()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                with mock.patch("app.restore_active_sessions", side_effect=slow_restore), \
                        mock.patch("app.recover_running_jobs", side_effect=finish_recover):
                    t0 = time.monotonic()
                    app = create_app(data_dir=tmp, async_startup=True)
                    elapsed = time.monotonic() - t0
                    self.assertIsNotNone(app)
                    self.assertLess(elapsed, 0.8)
                    self.assertTrue(started.wait(1.0))
                    release.set()
                    self.assertTrue(finished.wait(2.0))
        finally:
            release.set()
            _db.DB_PATH, _sess.COOKIE_DIR = saved


class StabilityMonitorTest(unittest.TestCase):
    def test_health_tracker_transitions_and_api_endpoint(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        from voyager import health

        tr = health.HealthTracker(max_threads=4)
        self.assertEqual(tr.snapshot()["status"], "HEALTHY")

        tr.record_db_lock("mapper.db", "served cached")
        snap = tr.snapshot()
        self.assertEqual(snap["status"], "DEGRADED")
        self.assertEqual(snap["db_locks"], 1)
        self.assertIn("mapper.db", snap["issues"][0]["message"])

        tr.record_probe(False, error="timed out", web_alive=True)
        self.assertEqual(tr.snapshot()["status"], "DEGRADED")
        tr.record_probe(False, error="timed out", web_alive=True)
        self.assertEqual(tr.snapshot()["status"], "UNSTABLE")
        tr.record_probe(True, latency_ms=12.3, web_alive=True)
        self.assertEqual(tr.snapshot()["probe_failures"], 0)
        self.assertEqual(tr.snapshot()["probe_ms"], 12.3)

        saved = (_db.DB_PATH, _sess.COOKIE_DIR)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                health.tracker.reset(max_threads=24)
                app = create_app(data_dir=tmp)
                tok = app.config["VOYAGER_TOKEN"]
                r = app.test_client().get("/api/health", headers={"X-Voyager-Token": tok})
                self.assertEqual(r.status_code, 200)
                body = r.get_json()
                self.assertEqual(body["status"], "HEALTHY")
                self.assertEqual(body["max_threads"], 24)
        finally:
            _db.DB_PATH, _sess.COOKIE_DIR = saved

    def test_terminal_ui_renders_stability_panel(self):
        from monitors.terminal_ui import TerminalUI

        class FakeScreen:
            def __init__(self):
                self.lines = []

            def addstr(self, y, x, text, *attr):
                self.lines.append((y, x, str(text)))

        ui = TerminalUI.__new__(TerminalUI)
        ui.screen = FakeScreen()
        ui.max_y, ui.max_x = 40, 120
        ui.stability = {
            "status": "DEGRADED",
            "web_thread_alive": True,
            "probe_ok": True,
            "probe_ms": 14.0,
            "probe_failures": 0,
            "in_flight": 2,
            "peak_in_flight": 5,
            "max_threads": 24,
            "slow_requests": 1,
            "http_5xx": 0,
            "db_locks": 3,
            "issues": [{"time": "21:42:10", "severity": "warn", "category": "db_lock",
                        "message": "SQLite busy on mapper.db (served cached)"}],
        }
        with mock.patch("monitors.terminal_ui.curses.color_pair", return_value=0):
            next_y = ui._render_stability(5, 0)
        rendered = "\n".join(t for _, _, t in ui.screen.lines)
        self.assertGreater(next_y, 7)
        self.assertIn("SERVER STABILITY", rendered)
        self.assertIn("[DEGRADED]", rendered)
        self.assertIn("DB locks: 3", rendered)
        self.assertIn("SQLite busy on mapper.db", rendered)

    def test_direct_urlopen_bypasses_system_proxy(self):
        import urllib.request
        import run as run_mod

        handlers_seen = []
        orig_build = urllib.request.build_opener

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"{}"

        class FakeOpener:
            def open(self, req, timeout=3):
                return FakeResp()

        def capture_build(*handlers):
            handlers_seen.extend(handlers)
            return FakeOpener()

        with mock.patch("urllib.request.build_opener", side_effect=capture_build):
            run_mod._TOKEN["value"] = "test-tok"
            ms = run_mod._probe_health("127.0.0.1", timeout=2)
        self.assertGreaterEqual(ms, 0.0)
        self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in handlers_seen))
        self.assertEqual(run_mod._probe_host(), "127.0.0.1")


class SlowRequestEliminationTest(unittest.TestCase):
    def test_investigation_page_never_blocks_on_slow_refresh_and_uses_per_slug_locks(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess, workbench as wb

        saved = (_db.DB_PATH, _sess.COOKIE_DIR, wb.core.INV_ROOT)
        entered = threading.Event()
        release = threading.Event()
        done = threading.Event()

        def slow_refresh(slug, include_creds=True):
            entered.set()
            release.wait(2.0)
            done.set()
            return None

        try:
            with tempfile.TemporaryDirectory() as tmp:
                inv_root = Path(tmp) / "investigations"
                d = inv_root / "case-fast"
                (d / "jobs").mkdir(parents=True)
                from voyager import common
                (d / "investigation.json").write_text(
                    json.dumps({"slug": "case-fast", "name": "Fast Case", "earliest": "-24h",
                                "latest": "now", "version": common.FORMAT_VERSION}),
                    encoding="utf-8",
                )
                wb.core.INV_ROOT = inv_root
                wb._REFRESH_INFLIGHT.clear()
                app = create_app(data_dir=tmp)
                tok = app.config["VOYAGER_TOKEN"]
                with mock.patch.object(wb.reports, "refresh_report", side_effect=slow_refresh):
                    t0 = time.monotonic()
                    r = app.test_client().get("/investigations/case-fast", headers={"X-Voyager-Token": tok})
                    elapsed = time.monotonic() - t0
                    self.assertEqual(r.status_code, 200)
                    self.assertLess(elapsed, 0.8)
                    self.assertTrue(entered.wait(1.0))
                    # Second call while first is in flight is deduplicated
                    self.assertFalse(wb.refresh_report_async("case-fast"))
                    release.set()
                    self.assertTrue(done.wait(2.0))
                # Distinct slugs get independent locks
                self.assertIsNot(wb._slug_refresh_lock("case-a"), wb._slug_refresh_lock("case-b"))
        finally:
            release.set()
            _db.DB_PATH, _sess.COOKIE_DIR, wb.core.INV_ROOT = saved

    def test_wal_churn_does_not_thrash_suggested_entities_seed_stats_or_auto_added(self):
        from app.services import workbench as wb
        from voyager import cred_seeds, mapper_store
        from voyager.analyzers.incident import workspace as ws_mod

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "case-wal"
            ed = d / "entities"
            ed.mkdir(parents=True)
            (ed / "case.json").write_text(json.dumps({
                "seeds": [
                    {"value": "alice", "slug": "alice", "done": True},
                    {"value": "S3cr3t!Pass99", "slug": "k1_cred-1234", "kind": "credential", "done": True},
                ]
            }), encoding="utf-8")
            (ed / "credentials_found.json").write_text(json.dumps([
                {"ref": "K1", "value": "S3cr3t!Pass99", "verdict": "in clear", "cred_type": "Password", "account": "alice"},
            ]), encoding="utf-8")
            con = sqlite3.connect(str(ed / "mapper.db"))
            con.executescript(mapper_store.SCHEMA)
            con.executescript(ws_mod.SCHEMA)
            con.execute("INSERT INTO s1 VALUES ('seeds/alice/stage1', 'main', 'auth', 1700000000, 'count', 10)")
            con.execute("INSERT INTO s1 VALUES ('seeds/k1_cred-1234/stage1', 'main', 'auth', 1700000000, 'count', 2)")
            con.execute(
                "INSERT OR REPLACE INTO ws_snapshot VALUES ('snapshot', ?)",
                (json.dumps({"episodes": [], "http_analysis": {"items": []}, "kerberos_analysis": {"findings": []}}),),
            )
            con.commit()
            con.close()
            (ed / "incident_report.html").write_text("<html>report</html>", encoding="utf-8")

            wb._seed_stats_cache.clear()
            wb._suggested_cache.clear()
            cred_seeds._AUTO_CACHE.clear()
            cred_seeds._FOUND_CACHE.clear()

            # Prime caches
            seeds = json.loads((ed / "case.json").read_text())["seeds"]
            s1 = wb._seed_stats(ed, seeds)
            self.assertEqual(s1["alice"][0], 10)
            wb.suggested_entities(d)
            self.assertEqual(cred_seeds.auto_added(ed, prune_stale=False), [])

            # Simulate active Splunk pull churning mapper.db-wal
            (ed / "mapper.db-wal").write_bytes(b"wal-churn-1" * 100)

            with mock.patch.object(ws_mod, "read", side_effect=AssertionError("ws_mod.read should be cached")):
                wb.suggested_entities(d)
            with mock.patch("sqlite3.connect", side_effect=AssertionError("SQLite should be throttled/cached")):
                self.assertEqual(wb._seed_stats(ed, seeds)["alice"][0], 10)
                self.assertEqual(cred_seeds.auto_added(ed, prune_stale=False), [])

            # Dismissing an entity writes d/credentials_unmapped.json -> invalidates suggested_entities signature
            sig_before = wb._suggested_sig(d, None)
            cred_seeds.dismiss(ed, ["198.51.100.7"])
            sig_after = wb._suggested_sig(d, None)
            self.assertNotEqual(sig_before, sig_after)


if __name__ == "__main__":
    unittest.main()
