"""Storage compaction is on by default (owner opt-in) and can never trap the owner with a kept recovery copy:
an uncertain report check before pruning changes nothing and leaves no copy; a kept copy can be resolved by the
owner (keep the compacted database and delete the copy, or restore the copy in place)."""
import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store as ms  # noqa: E402
from voyager import storage_compact as sc  # noqa: E402
from voyager.analyzers.anomalies import SCHEMA as ANOM_SCHEMA  # noqa: E402
from voyager.analyzers.auth import store as auth_store  # noqa: E402


def _make_inv(root: Path, name: str) -> Path:
    inv = root / name
    ed = inv / "entities"
    run = "seeds/01_alice/raw/app__log"
    (ed / run).mkdir(parents=True)
    (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
    base_hr = (1765000800 // 3600) * 3600
    con = sqlite3.connect(str(ed / "mapper.db"))
    try:
        con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
        for i in range(40):
            hr = base_hr + i * 3600
            raw = f"2026-12-10 00:00:00 routine seq={i} " + ("r" * 200)
            h = hashlib.sha1(raw.encode()).digest()
            con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 10, raw))
            ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
            if i == 0:
                con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", "sig-r", 40, hr, hr + 40 * 3600, ev_id))
            con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", "sig-r", hr, ev_id))
        con.commit()
    finally:
        con.close()
    return inv


def _kind_ex_rows(inv: Path) -> int:
    con = sqlite3.connect(str(inv / "entities" / "mapper.db"))
    try:
        return con.execute("SELECT COUNT(*) FROM kind_ex").fetchone()[0]
    finally:
        con.close()


class CompactRecoveryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _force_kept_copy(self, inv, after=("sha-after-diff", [])):
        # A failed report check is undone automatically; only an undo that cannot be applied is kept.
        with mock.patch.object(sc, "_report_parity_digest", side_effect=[("sha-before", []), after]), \
                mock.patch.object(sc, "_apply_undo", side_effect=sqlite3.OperationalError("disk I/O error")):
            res = sc.compact_investigation(inv)
        self.assertTrue((inv / "entities" / "mapper.undo.db").is_file())
        return res

    def test_uncertain_report_check_before_pruning_changes_nothing_and_keeps_no_copy(self):
        inv = _make_inv(self.root, "case-unc")
        with mock.patch.object(sc, "_report_parity_digest", return_value=None):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["failed"])
        self.assertFalse(res["recovery_pending"])
        self.assertIn("could not be checked", res["reason"])
        self.assertFalse((inv / "entities" / "mapper.undo.db").exists())
        self.assertFalse((inv / "entities" / "mapper.undo.reason.txt").exists())
        self.assertEqual(_kind_ex_rows(inv), 40)
        self.assertFalse(sc._recovery_status(inv / "entities")[0])

    def test_kept_copy_reason_tells_uncertain_from_mismatch(self):
        a = _make_inv(self.root, "case-mis")
        self.assertIn("mismatch", self._force_kept_copy(a)["reason"])
        b = _make_inv(self.root, "case-unc2")
        reason = self._force_kept_copy(b, after=None)["reason"]
        self.assertIn("could not be checked", reason)
        self.assertNotIn("mismatch", reason)

    def test_keep_compacted_deletes_copy_and_unblocks_compaction(self):
        inv = _make_inv(self.root, "case-keep")
        self._force_kept_copy(inv)
        pruned = _kind_ex_rows(inv)
        self.assertLess(pruned, 40)
        res = sc.resolve_recovery(inv, "keep")
        self.assertEqual(res["action"], "keep")
        ed = inv / "entities"
        self.assertFalse((ed / "mapper.undo.db").exists())
        self.assertFalse((ed / "mapper.undo.reason.txt").exists())
        self.assertFalse(sc._recovery_status(ed)[0])
        self.assertEqual(_kind_ex_rows(inv), pruned)
        again = sc.compact_investigation(inv)
        self.assertFalse(again["recovery_pending"])
        self.assertNotIn("recovery copy", again["reason"])

    def test_restore_copy_puts_back_the_original_rows_in_place(self):
        inv = _make_inv(self.root, "case-restore")
        self._force_kept_copy(inv)
        self.assertLess(_kind_ex_rows(inv), 40)
        res = sc.resolve_recovery(inv, "restore")
        self.assertEqual(res["action"], "restore")
        ed = inv / "entities"
        self.assertEqual(_kind_ex_rows(inv), 40)
        self.assertFalse((ed / "mapper.undo.db").exists())
        self.assertFalse((ed / "mapper.undo.reason.txt").exists())
        con = sqlite3.connect(str(ed / "mapper.db"))
        try:
            self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            con.close()

    def test_resolve_refuses_unknown_action_missing_copy_and_running_compaction(self):
        inv = _make_inv(self.root, "case-ref")
        with self.assertRaises(ValueError):
            sc.resolve_recovery(inv, "keep")          # no copy kept
        self._force_kept_copy(inv)
        with self.assertRaises(ValueError):
            sc.resolve_recovery(inv, "drop-all")
        lock = sc._InvCompactLock(sc._lock_path_for(inv))
        self.assertTrue(lock.acquire())
        try:
            import threading
            err = []

            def other():
                try:
                    sc.resolve_recovery(inv, "keep")
                except RuntimeError as e:
                    err.append(e)
            t = threading.Thread(target=other)
            t.start()
            t.join()
            self.assertEqual(len(err), 1)
        finally:
            lock.release()
        self.assertTrue((inv / "entities" / "mapper.undo.db").is_file())


class CompactSettingsAndRouteTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_auto_compact_defaults_on_and_is_a_saved_setting(self):
        from voyager import voyager_settings as vs
        self.assertTrue(vs.DEFAULTS["auto_compact"])
        vs.save({"auto_compact": False})
        self.assertFalse(vs.load()["auto_compact"])
        vs.save({"auto_compact": True})
        self.assertTrue(vs.load()["auto_compact"])
        html = (ROOT / "app" / "templates" / "settings.html").read_text(encoding="utf-8")
        self.assertIn('id="s-compact"', html)
        js = (ROOT / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
        self.assertIn("auto_compact: $('#s-compact')", js)
        self.assertIn("/compact/recovery", js)

    def test_idle_compaction_does_not_retry_a_failed_investigation_until_it_changes(self):
        from app.services import workbench as wb
        inv = _make_inv(self.root, "case-idle")
        (inv / "investigation.json").write_text("{}", encoding="utf-8")
        failed = {"failed": True, "reason": "report could not be checked before pruning (MemoryError); nothing was changed",
                  "reclaimed_bytes": 0}
        with mock.patch.object(wb, "INV_ROOT", self.root),                 mock.patch.object(wb, "is_app_idle", return_value=True),                 mock.patch.object(sc, "inspect_investigation", return_value={"needs_compaction": True, "total_bytes": 5}),                 mock.patch.object(sc, "_compact_investigation", return_value=failed) as comp:
            wb.compact_idle_tick()
            wb.compact_idle_tick()
            self.assertEqual(comp.call_count, 1)
        (inv / "investigation.json").write_text('{"name": "changed"}', encoding="utf-8")   # the case changed
        with mock.patch.object(wb, "INV_ROOT", self.root),                 mock.patch.object(wb, "is_app_idle", return_value=True),                 mock.patch.object(sc, "inspect_investigation", return_value={"needs_compaction": True, "total_bytes": 9}),                 mock.patch.object(sc, "_compact_investigation", return_value=failed) as comp:
            wb.compact_idle_tick()
            self.assertEqual(comp.call_count, 1)

    def test_manual_compact_works_with_idle_compaction_off(self):
        from app.services import workbench as wb
        from voyager import voyager_settings as vs
        inv = _make_inv(self.root, "case-manual")
        with mock.patch.object(wb, "inv_dir", return_value=inv), \
                mock.patch.object(wb, "_inv_busy", return_value=False), \
                mock.patch.object(wb, "_new_job", return_value="j1"), \
                mock.patch.object(wb, "_spawn"), \
                mock.patch.object(vs, "load", return_value={"auto_compact": False}):
            self.assertEqual(wb.start_compact("case-manual"), "j1")

    def test_recovery_route_resolves_and_refuses_while_busy(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        inv = _make_inv(self.root, "case-route")
        with mock.patch.object(sc, "_report_parity_digest", side_effect=[("a", []), ("b", [])]), \
                mock.patch.object(sc, "_apply_undo", side_effect=sqlite3.OperationalError("disk I/O error")):
            sc.compact_investigation(inv)
        backup = inv / "entities" / "mapper.undo.db"
        self.assertTrue(backup.is_file())
        orig = (_db.DB_PATH, _sess.COOKIE_DIR)
        try:
            app = create_app(data_dir=str(self.root / "flask-data"))
            client = app.test_client()
            client.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
            with mock.patch.object(wb, "inv_dir", return_value=inv), \
                    mock.patch.object(wb, "_inv_busy", return_value=True):
                r = client.post("/api/inv/case-route/compact/recovery", json={"action": "keep"})
                self.assertEqual(r.status_code, 409)
                self.assertTrue(backup.is_file())
            with mock.patch.object(wb, "inv_dir", return_value=inv), \
                    mock.patch.object(wb, "_inv_busy", return_value=False):
                r = client.post("/api/inv/case-route/compact/recovery", json={"action": "bogus"})
                self.assertEqual(r.status_code, 400)
                r = client.post("/api/inv/case-route/compact/recovery", json={"action": "keep"})
                self.assertEqual(r.status_code, 200, r.get_json())
                self.assertFalse(backup.exists())
        finally:
            _db.DB_PATH, _sess.COOKIE_DIR = orig


if __name__ == "__main__":
    unittest.main()
