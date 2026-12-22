"""Live-only transport: overview first, followed by ordered episode batches from that same read."""
import json

from . import problems


def lines(snap, case_dir):
    # The canvas reads relations (or synthesizes them from episodes), never the separate
    # episode links. The regular JSON API and the offline export still carry both.
    snap.pop("links", None)
    episodes = snap.pop("episodes")
    encode = json.JSONEncoder(separators=(",", ":"), allow_nan=False).encode
    try:
        yield encode({"snapshot": snap, "total": len(episodes)}) + "\n"
        # Bound each encode/parse turn independently of the total episode count.
        size = 128
        for start in range(0, len(episodes), size):
            yield encode(episodes[start:start + size]) + "\n"
    except GeneratorExit:
        problems.record(case_dir, "workspace", "cancelled", step="serialize")
        raise
    except Exception:
        problems.record(case_dir, "workspace", "failed", "error", "serialize")
        raise
    problems.record(case_dir, "workspace", "ok", step="read")
    yield '{"done":true}\n'
