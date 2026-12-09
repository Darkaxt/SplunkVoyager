"""The vendored Payload Analyzer (payload_analyzer/): flat scripts that import each other by bare name, so its
folder must be on sys.path. This is the one place Voyager edits sys.path (Stage 5, A1)."""
import importlib
import sys
from pathlib import Path

PA = Path(__file__).resolve().parents[1] / "payload_analyzer"


def module(name):
    """A Payload Analyzer module (report_builder, paxio, payload_assessor, ...) imported from its folder."""
    if str(PA) not in sys.path:
        sys.path.insert(0, str(PA))
    for flat in ("payload_analyzer", "payload_assessor"):
        m = sys.modules.get(flat)
        if m is not None and getattr(m, "__file__", None) is None:
            del sys.modules[flat]                       # the folder, imported earlier as a namespace package
    return importlib.import_module(name)
