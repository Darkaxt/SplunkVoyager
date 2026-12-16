"""Stage 7 (C2, characterization): the attack map is served from the run's attack.db alone; no analysis.json, report
or other run file is read for the map's summary and its queries."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import voyager_settings  # noqa: E402
from test_attack_map_nocaps import make_export_store  # noqa: E402


class StoreOnlyMapTest(unittest.TestCase):
    def test_map_served_from_attack_db_alone(self):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            paths = (_db.DB_PATH, _sess.COOKIE_DIR)
            with mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"), \
                    mock.patch.object(wb.core, "INV_ROOT", d / "investigations"):
                from app import create_app
                app = create_app(data_dir=t)
                try:
                    c = app.test_client()
                    c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
                    inv = d / "investigations" / "case"
                    (inv / "jobs").mkdir(parents=True)
                    (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "case", "version": 1}))
                    nd = inv / "network" / "network-1"
                    make_export_store(nd, addresses=12, heavy=5)
                    self.assertEqual(sorted(p.name for p in nd.iterdir()), ["attack.db"])
                    r = c.get("/api/inv/case/network/network-1/map/summary2")
                    self.assertEqual(r.status_code, 200, r.data[:300])
                    src = {n["label"]: n for n in r.json["nodes_src"] if n["kind"] == "address"}
                    self.assertEqual(src["10.0.0.1"]["payloads"], 5)
                    self.assertEqual(len(src), 12)
                    r = c.post("/api/inv/case/network/network-1/map/sql", json={"sql": "SELECT count(*) FROM payload"})
                    self.assertEqual(r.status_code, 200, r.data[:300])
                    self.assertIn(16, r.json["rows"][0])
                    self.assertEqual(sorted(p.name for p in nd.iterdir() if p.suffix != ".db"), [])
                finally:
                    _db.DB_PATH, _sess.COOKIE_DIR = paths


if __name__ == "__main__":
    unittest.main()
