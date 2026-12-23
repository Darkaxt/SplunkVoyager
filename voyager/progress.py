"""What a long job step is doing now (T3): the job runner names a stage file per step in $VOYAGER_STAGE_FILE, a step
writes its current stage there, and the investigation page shows it beside the time spent in the step.

Without the variable (a step run by hand) stage() does nothing. Writing never fails the step."""
import contextlib
from contextvars import ContextVar
import json
import os
import threading
import time

from voyager.voyager_settings import env

ENV = "VOYAGER_STAGE_FILE"
_last = [None]                  # (path, text, done, total) last written: a loop may report the same stage often


report_check = ContextVar('report_check', default=None)


@contextlib.contextmanager
def waiting(text):
    """The step waits for something outside it: said in place of what it was doing, which is said again after."""
    was = _last[0]
    was = was if was and was[0] == env(ENV) else None
    stage(text, *(was[2:] if was else ()))
    try:
        yield
    finally:
        if _last[0] and _last[0][:2] == (env(ENV), text[:200]):       # another thread may have said more since
            stage(*(was[1:] if was else ("",)))


def checkpoint():
    """Only a top-up's local report installs a check, scoped to its own call stack."""
    check = report_check.get()
    if check:
        check()


def stage(text, done=None, total=None):
    path = env(ENV)
    if not path:
        return
    key = (path, str(text)[:200], done, total)
    if key == _last[0] and os.path.exists(path):
        return
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"     # the stream's refresh thread reports too
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"stage": str(text)[:200], "done": done, "total": total, "t": time.time()}, f)
        try:
            os.replace(tmp, path)
        except PermissionError:         # the page reading the file right now (Windows): once more, after it let go
            time.sleep(0.05)
            os.replace(tmp, path)
        _last[0] = key
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
