"""An archived case: kept open for review (report, workspace, workbook, exports) with every sync and write frozen.

The flag is `"archived": {"at": ..., "report_version": ...}` in the case's investigation.json, written atomically
under the file's lock before anything else happens, so it survives restarts and updates. `frozen()` is the one guard:
rebuild.require_available() calls it at every admission point (queue entry, spawn, the runner's claim at dequeue,
case writers), the runner calls it before each step, and the background schedulers skip the case on it alone."""
import json
from pathlib import Path

from voyager import common

KEY = "archived"
REFUSED = "This investigation is archived: Unarchive it to search, extend, refresh or change it."


def _path(inv):
    return Path(inv) / "investigation.json"


def state(inv):
    """The archive record of the case, or None. An investigation.json that cannot be read counts as archived: a
    frozen case must never start work because its flag was being replaced at that instant."""
    try:
        meta = json.loads(_path(inv).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"at": None, "unreadable": True}
    rec = meta.get(KEY) if isinstance(meta, dict) else None
    return rec if isinstance(rec, dict) else None


def frozen(inv, owner=None):
    """The archive record when nothing may start on the case; None otherwise. `owner`: a job the archive itself
    started (its compaction), which alone may run."""
    rec = state(inv)
    if rec is None or (owner and owner == rec.get("job")):
        return None
    return rec


def check(inv, owner=None):
    if frozen(inv, owner) is not None:
        raise RuntimeError(REFUSED)


def _update(inv, fn):
    from voyager import jobrun
    p = _path(inv)
    with jobrun.locked(p):
        meta = common.read_json(p, None)
        if not isinstance(meta, dict):
            raise FileNotFoundError(Path(inv).name)
        out = fn(meta)
        common.write_json_atomic(p, meta)
        return out


def mark(inv, record):
    """Archive the case; an archived case keeps its first record. Returns the record in force."""
    def put(meta):
        if not isinstance(meta.get(KEY), dict):
            meta[KEY] = dict(record)
        return meta[KEY]
    return _update(inv, put)


def amend(inv, **fields):
    """Add fields to the archive record of a case that is still archived (the compaction's job and outcome)."""
    def put(meta):
        if isinstance(meta.get(KEY), dict):
            meta[KEY].update(fields)
            return meta[KEY]
        return None
    return _update(inv, put)


def clear(inv):
    return _update(inv, lambda meta: meta.pop(KEY, None))
