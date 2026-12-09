"""Every test, and every process a test starts, reads a temporary settings file instead of data/settings.json."""
import atexit
import os
import shutil
import tempfile
from pathlib import Path

_dir = tempfile.mkdtemp(prefix="voyager-tests-")
os.environ["VOYAGER_SETTINGS"] = str(Path(_dir) / "settings.json")
atexit.register(shutil.rmtree, _dir, True)
