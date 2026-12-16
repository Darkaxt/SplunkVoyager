"""No test reaches the real data/ folder: the root conftest points the app's database, cookie folder, token folder
and investigations at a temporary folder before any test runs (a test that calls create_app() without data_dir
once migrated the real database)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REAL = (ROOT / "data").resolve()


def under_real_data(p):
    p = Path(p).resolve()
    return p == REAL or REAL in p.parents


class TestIsolationTest(unittest.TestCase):
    def test_app_paths_are_not_the_real_data_folder(self):
        import app
        from app.models import database
        from app.services import session, workbench
        for name, p in (("database.DB_PATH", database.DB_PATH), ("session.COOKIE_DIR", session.COOKIE_DIR),
                        ("app.DATA_DIR", app.DATA_DIR), ("workbench.core.INV_ROOT", workbench.core.INV_ROOT)):
            with self.subTest(name):
                self.assertFalse(under_real_data(p), f"{name} = {p}")


if __name__ == "__main__":
    unittest.main()
