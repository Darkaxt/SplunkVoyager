"""Discarding a conversion's pre-install stage on its own (#81): an export-era run's `.convert` folder that never
reached its install. Its own files go (the marker last, so an interrupted discard is found again); anything else
refuses the discard before a file is touched. Whole-case rebuilds use network_stream.convert_scratch directly."""
from __future__ import annotations

import hashlib
from pathlib import Path

from voyager.storage_compact import locking


def stage_stamp(nd, owned):
    """Bind a delayed confirmation to this generation, without reading the stream database."""
    h = hashlib.sha256()
    for path in sorted(owned):
        stat = path.stat()
        h.update(repr((path.relative_to(nd).as_posix(), stat.st_ino, stat.st_size, stat.st_mtime_ns)).encode())
    return h.hexdigest()


def discard_convert_stage(run_dir, *, check_only=False, lock_held=False, stamp=None) -> dict:
    """{ok, removed, kept_unknown, freed_bytes, reason}: removed lists the run-relative files that go (or would go,
    check_only), kept_unknown what is not the conversion's. Refused, with nothing touched, unless the stage was read
    from the run's export as it is now, no conversion record or earlier-results folder is there, no link is on the
    way and nothing unknown is in it. Unless lock_held, the investigation's admission and compaction lock are held
    through the deletion (a job, a compaction or a pending rebuild refuses it)."""
    from voyager import network_stream, rebuild
    nd = Path(run_dir)
    inv = nd.parent.parent

    def rel(p):
        return p.relative_to(nd).as_posix()

    def verdict():
        try:
            owned, unknown = network_stream.convert_scratch(nd, verify_source=True)
            if stamp is not None and stamp != stage_stamp(nd, owned):
                raise ValueError("conversion scratch changed; review it again before discarding")
        except ValueError as e:
            return None, {"ok": False, "removed": [], "kept_unknown": [], "freed_bytes": 0, "reason": str(e)}
        res = {"ok": not unknown, "removed": [rel(p) for p in owned], "kept_unknown": [rel(p) for p in unknown],
               "freed_bytes": sum(p.stat().st_size for p in owned if p.is_file()),
               "reason": (f"{network_stream.CONVERT_DIR} holds files the conversion did not make; nothing is removed"
                          if unknown else "")}
        return owned, res

    if lock_held or check_only:
        owned, res = verdict()
        if check_only or not res["ok"]:
            return res
        return _remove(nd, owned, res)
    with rebuild.admission(inv):
        if (inv / rebuild.MARK).exists():
            return {"ok": False, "removed": [], "kept_unknown": [], "freed_bytes": 0,
                    "reason": "a rebuild of the investigation is pending"}
        lock = locking._InvCompactLock(locking._lock_path_for(nd))
        if not lock.acquire():
            return {"ok": False, "removed": [], "kept_unknown": [], "freed_bytes": 0,
                    "reason": "a compaction or rebuild is working on this investigation"}
        try:
            owned, res = verdict()
            if not res["ok"]:
                return res
            return _remove(nd, owned, res)
        finally:
            lock.release()


def _remove(nd: Path, owned: list, res: dict) -> dict:
    from voyager import network_stream
    stage = nd / network_stream.CONVERT_DIR
    try:
        for p in sorted(owned, key=lambda q: q.name == "source.json"):      # the marker last
            p.unlink(missing_ok=True)
    except OSError as e:
        return {**res, "ok": False, "reason": f"a file of {network_stream.CONVERT_DIR} could not be removed "
                                              f"({type(e).__name__}); discard it again later"}
    for d in (stage / "findings", stage):
        try:
            d.rmdir()
        except OSError:
            pass
    return res
