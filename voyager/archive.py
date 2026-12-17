"""An archived case: kept open for review (report, workspace, workbook, exports) with every sync and write frozen.

The flag is `"archived": {"at": ..., "report_version": ...}` in the case's investigation.json, written atomically
under the file's lock before anything else happens, so it survives restarts and updates. Every writer of
investigation.json holds that lock (jobrun.locked) and so does every read here: a reader never meets a file being
replaced, and a file that still cannot be read is damaged, not busy.

`frozen()` is the one guard: rebuild.require_available() calls it at every admission point (queue entry, spawn, the
runner's claim at dequeue, case writers), and the background schedulers skip the case on it alone; an unreadable
flag refuses there. `archived()` is the runner's check before each step: only a flag positively read stops a job that
is already running."""
import json
from contextlib import contextmanager
from pathlib import Path

from voyager import common

KEY = "archived"
REFUSED = "This investigation is archived: Unarchive it to search, extend, refresh or change it."
UNREADABLE = "This investigation's investigation.json cannot be read, so nothing is started on it."


def _path(inv):
    return Path(inv) / "investigation.json"


def _record(meta):
    rec = meta.get(KEY) if isinstance(meta, dict) else None
    return rec if isinstance(rec, dict) else None


def state(inv):
    """The archive record of the case, or None. Read under the writers' lock. Raises OSError or ValueError when the
    file cannot be read or parsed (never taken for "not archived")."""
    from voyager import jobrun
    p = _path(inv)
    if not p.is_file():                     # no case here (a job folder of the source profiler): nothing to lock
        return None
    with jobrun.locked(p):
        try:
            return _record(json.loads(p.read_text(encoding="utf-8")))
        except FileNotFoundError:           # the case was removed meanwhile
            return None


def frozen(inv, owner=None):
    """The archive record when nothing may start on the case; None otherwise. An unreadable flag counts as frozen
    here ({"unreadable": True}): admission refuses it and the schedulers skip the case. `owner`: a job the archive
    itself started (its compaction), which alone may run."""
    try:
        rec = state(inv)
    except (OSError, ValueError):
        return {"at": None, "unreadable": True}
    if rec is None or (owner and owner == rec.get("job")):
        return None
    return rec


def archived(inv, owner=None):
    """The archive record only when it is positively read; None when the case is not archived or the file cannot be
    read. For a job already running: it stops on an archive, never on a read error."""
    try:
        rec = state(inv)
    except (OSError, ValueError):
        return None
    if rec is None or (owner and owner == rec.get("job")):
        return None
    return rec


@contextmanager
def held(inv, owner=None):
    """The flag's lock for a writer's last step: yields what frozen() would return, read under the lock the archive
    writes its flag under, and keeps it held until the block ends. A write done inside only when it yields None
    lands before any archive; an archive written first is seen. Keep the block short: no waits inside."""
    from voyager import jobrun
    p = _path(inv)
    if not p.is_file():
        yield None
        return
    with jobrun.locked(p):
        try:
            rec = _record(json.loads(p.read_text(encoding="utf-8")))
        except FileNotFoundError:
            rec = None
        except (OSError, ValueError):
            rec = {"at": None, "unreadable": True}
        yield None if rec is None or (owner and owner == rec.get("job")) else rec


def check(inv, owner=None):
    rec = frozen(inv, owner)
    if rec is not None:
        raise RuntimeError(UNREADABLE if rec.get("unreadable") else REFUSED)


def _update(inv, fn):
    from voyager import jobrun
    p = _path(inv)
    with jobrun.locked(p):                  # the lock is not re-entrant: nothing in here reads through state()
        meta = common.read_json(p, None)
        if not isinstance(meta, dict):
            raise FileNotFoundError(Path(inv).name)
        out = fn(meta)
        common.write_json_atomic(p, meta)
        return out


def mark(inv, record, bound=None):
    """Archive the case; an archived case keeps its first record. Returns the record in force. `bound()`: fields
    read under the flag's lock as it is written (the published report's version), so a writer checking the flag under
    that lock (published.commit) changes them either before or never (#141)."""
    def put(meta):
        if not isinstance(meta.get(KEY), dict):
            meta[KEY] = dict(record, **(bound() if bound else {}))
        return meta[KEY]
    return _update(inv, put)


_ANY = object()


def amend(inv, token=_ANY, **fields):
    """Set fields of the archive record of a case that is still archived (the compaction's job, outcome, what it
    waits for); a field set to None is removed. With `token`, only that same archive's record is changed."""
    def put(meta):
        if isinstance(meta.get(KEY), dict) and (token is _ANY or meta[KEY].get("token") == token):
            meta[KEY].update(fields)
            for k in [k for k, v in fields.items() if v is None]:
                meta[KEY].pop(k, None)
            return meta[KEY]
        return None
    return _update(inv, put)


def clear(inv):
    return _update(inv, lambda meta: meta.pop(KEY, None))
