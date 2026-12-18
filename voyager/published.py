"""The published report of a case (#109, #113).

Each report run writes its whole set into a generation folder of its own, entities/report/<gen>/, and publishes it
with one atomic replace of a small pointer file, entities/report/current.json ({"gen": <gen>}). Readers resolve
through the pointer, so the set they read is always one generation, whatever stopped or failed. The previous
generation is cleared only after the pointer has moved. A case from before generations has no pointer: its flat
files in entities/ are read until its next report publishes one.

Everything is on the case's own volume and nothing is copied. Clearing never follows a link and removes only the
report's own files from a generation that is not published; anything else in it is kept, and so is the folder then.
Report runs are serialized by the case's entities lock, so a generation that is not published belongs to no one.
A pointer that is there but cannot be read (a reader holding it, a damaged file, a generation that is missing) makes
the published generation unknown, not absent: nothing is cleared then, and the one just published never is."""
import json
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path

from voyager.owned_discard import linked

NAMES = ("incident_report.html", "incident_report.md", "incident_events.xlsx", "incident_facts.json",
         "credentials_found.json", "explicit_accounts.json", "origin_process.json", "lineage_recovery.json")
DIR = "report"
POINTER = "current.json"
_GEN = re.compile(r"g\d{14}-[0-9a-f]{8}")
# what a writer of the set leaves beside its files while writing them (common.write_json_atomic, the workbook)
_TMP = re.compile("(?:" + "|".join(map(re.escape, NAMES)) + r")(?:\.\d+(?:-\d+)?)?\.tmp")


def _plain_dir(p):
    try:
        st = p.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(st.st_mode) and not linked(st)


UNKNOWN = object()


def _pointer(ed):
    """The published generation's folder; None when the case has no pointer (its flat files are the published set);
    UNKNOWN when a pointer is there but cannot be read now or names no usable generation."""
    d = Path(ed) / DIR
    if not os.path.lexists(d):
        return None
    if not _plain_dir(d):
        return UNKNOWN
    ptr = d / POINTER
    try:
        if linked(ptr.lstat()):
            return UNKNOWN
        gen = json.loads(ptr.read_text(encoding="utf-8")).get("gen")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError):
        return UNKNOWN
    if not isinstance(gen, str) or not _GEN.fullmatch(gen):
        return UNKNOWN
    g = d / gen
    return g if _plain_dir(g) else UNKNOWN


def current(ed):
    """The published generation's folder; None for a case with none (its flat files are the published set) or one
    whose pointer cannot be read now."""
    g = _pointer(ed)
    return None if g is UNKNOWN else g


def folder(ed):
    return current(ed) or Path(ed)


def path(ed, name):
    """Where the published `name` is read from."""
    return folder(ed) / name


def new_name():
    return f"g{time.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"


def _refuse_archived(ed):
    """A report run on a case archived (flag positively read, as a running job stops) publishes nothing."""
    from voyager import archive
    if archive.archived(Path(ed).parent) is not None:
        raise RuntimeError(archive.REFUSED)


def _unless_archived(ed, fn):
    """Run fn under the archive flag's lock, only while the case is not archived (positively read, as a running
    job stops): the archive lands before (refused) or after fn. fn never waits (#141)."""
    from voyager import archive
    with archive.held(Path(ed).parent) as rec:
        if rec is not None and not rec.get("unreadable"):
            raise RuntimeError(archive.REFUSED)
        return fn()


def begin(ed):
    """A fresh generation folder for one report run. Refused before anything changes when entities/report is not a
    plain folder or the name is already taken (a folder this run did not make is never written into), or when the
    case is archived."""
    _refuse_archived(ed)
    d = Path(ed) / DIR
    if os.path.lexists(d) and not _plain_dir(d):
        raise RuntimeError("Cannot write the report: entities/report is not a plain folder; nothing was changed")
    g = d / new_name()
    if os.path.lexists(g):
        raise FileExistsError(f"Cannot write the report: entities/report/{g.name} already exists; nothing was changed")
    d.mkdir(exist_ok=True)
    _unless_archived(ed, lambda: sweep(ed))         # a frozen case's generations are never swept
    g.mkdir()                                       # never exist_ok: a folder made meanwhile is refused too
    return g


def commit(ed, g, tries=40, wait=0.25):
    """Publish generation `g`: the pointer moves in one replace; then the set it replaced is cleared. Never on a case
    archived meanwhile (#141): each replace attempt, and the clearing after the one that succeeds, run under the
    archive flag's lock after checking it, which is never held across the waits for a reader to let the pointer go.
    A frozen case's pointer never moves and its generations are never swept; the unpublished one is swept by the
    next run after Unarchive."""
    _refuse_archived(ed)
    ptr = Path(ed) / DIR / POINTER
    tmp = ptr.with_name(f"{POINTER}.{os.getpid()}-{threading.get_ident()}.tmp")

    def attempt():
        try:
            os.replace(tmp, ptr)
        except PermissionError:                     # a reader holds the pointer (Windows): wait outside the lock
            return False
        _clear_flat(ed)
        sweep(ed, keep=g)                           # kept whatever the pointer reads back as now
        return True
    try:
        tmp.write_text(json.dumps({"gen": Path(g).name}, indent=2), encoding="utf-8")
        for i in range(tries):
            if _unless_archived(ed, attempt):
                return
            if i < tries - 1:
                time.sleep(wait)
        raise PermissionError(f"could not replace {ptr}: the file stayed in use")
    finally:
        tmp.unlink(missing_ok=True)


def _remove(p):
    try:
        st = p.lstat()
        if stat.S_ISREG(st.st_mode) and not linked(st):
            p.unlink()
    except (FileNotFoundError, PermissionError):     # an open reader on Windows: cleared on the next run
        pass


def _clear_flat(ed):
    for name in NAMES:
        _remove(Path(ed) / name)


def sweep(ed, keep=None):
    """Clear the generations that are not published: the report's own files only; a folder left empty goes. Nothing
    is cleared while the pointer cannot be read (it may name any of them); `keep` (the one just published) never."""
    d = Path(ed) / DIR
    if not _plain_dir(d):
        return
    cur = _pointer(ed)
    if cur is UNKNOWN:
        return
    kept = {p.name for p in (cur, keep) if p is not None}
    for g in list(d.iterdir()):
        if g.name in kept or not _GEN.fullmatch(g.name) or not _plain_dir(g):
            continue
        for f in list(g.iterdir()):
            if f.name in NAMES or _TMP.fullmatch(f.name):
                _remove(f)
        try:
            g.rmdir()
        except OSError:                             # something else is in it (kept), or it is in use
            pass


def drop(ed):
    """No published report any more: the pointer, the report's files of every generation, and the flat ones."""
    _clear_flat(ed)
    d = Path(ed) / DIR
    if not _plain_dir(d):
        return
    _remove(d / POINTER)
    sweep(ed)
    try:
        d.rmdir()
    except OSError:
        pass
