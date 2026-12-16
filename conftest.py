"""Every test, and every process a test starts, reads a temporary settings file instead of data/settings.json; and
the app's database, cookie folder, token folder and investigations point at a temporary folder, so a test that
forgets to pass data_dir to create_app() never reaches the real data/ (tests/test_test_isolation.py)."""
import atexit
import os
import shutil
import tempfile
from pathlib import Path

_dir = tempfile.mkdtemp(prefix="voyager-tests-")
os.environ["VOYAGER_SETTINGS"] = str(Path(_dir) / "settings.json")
atexit.register(shutil.rmtree, _dir, True)


def pytest_configure(config):
    import app
    from app.models import database
    from app.services import session, workbench
    data = Path(_dir) / "data"
    (data / "cookies").mkdir(parents=True, exist_ok=True)
    database.DB_PATH = str(data / os.path.basename(database.DB_PATH))
    session.COOKIE_DIR = str(data / "cookies")
    app.DATA_DIR = str(data)
    workbench.core.INV_ROOT = data / "investigations"
