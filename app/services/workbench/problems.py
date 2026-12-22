"""Per-case workspace and PDF problem log. Fixed allowlisted words, durations and UTC timestamps only."""
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

FILENAME = "problems.json"
KINDS = frozenset({"workspace", "pdf"})
STATES = frozenset({"running", "ok", "failed", "missing"})
REASONS = frozenset({
    "timeout", "network", "http_4xx", "http_5xx", "parse", "render",
    "locked", "changed", "corrupt", "missing", "browser", "error",
})
STEPS = frozenset({
    "read", "serialize", "fetch", "parse", "render",
    "bundle", "html", "pdf", "export",
})


def _utc(ts):
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def _read(case_dir):
    path = Path(case_dir) / FILENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(case_path, data):
    payload = json.dumps(data, separators=(",", ":"))
    fd, tmp_name = tempfile.mkstemp(prefix=".problems-", suffix=".tmp", dir=str(case_path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_name, case_path / FILENAME)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False
    return True


def start(case_dir, kind, step=None, *, now=None):
    """Record the start of a workspace load or PDF build so stuck/slow runs show on the status bridge."""
    if kind not in KINDS:
        return False
    case_path = Path(case_dir)
    if not case_path.is_dir():
        return False
    ts = float(time.time() if now is None else now)
    data = _read(case_path)
    entry = {"state": "running", "started": ts}
    if step in STEPS:
        entry["step"] = step
    data[kind] = entry
    return _write(case_path, data)


def record(case_dir, kind, state, reason=None, step=None, *, now=None, duration_s=None):
    """Record a workspace or PDF outcome for one case using only fixed allowlisted words and duration."""
    if kind not in KINDS or state not in STATES:
        return False
    if state == "running":
        return start(case_dir, kind, step=step, now=now)
    clean_reason = reason if reason in REASONS else ("error" if state == "failed" else None)
    clean_step = step if step in STEPS else None
    ts = float(time.time() if now is None else now)
    case_path = Path(case_dir)
    if not case_path.is_dir():
        return False
    data = _read(case_path)
    prev = data.get(kind) if isinstance(data.get(kind), dict) else {}
    dur = None
    if isinstance(duration_s, (int, float)) and duration_s >= 0:
        dur = int(round(duration_s))
    elif prev.get("state") == "running" and isinstance(prev.get("started"), (int, float)):
        dur = max(0, int(round(ts - float(prev["started"]))))
    entry = {"state": state, "at": ts}
    if dur is not None:
        entry["duration_s"] = dur
    if clean_reason:
        entry["reason"] = clean_reason
    if clean_step:
        entry["step"] = clean_step
    data[kind] = entry
    return _write(case_path, data)


def _format_part(entry, *, allow_missing=False):
    if not isinstance(entry, dict):
        return "unknown", None
    state = entry.get("state")
    if state == "running":
        started = entry.get("started")
        ts = float(started) if isinstance(started, (int, float)) else None
        return (f"running since {_utc(ts)}" if ts is not None else "running"), ts
    at = entry.get("at")
    ts = float(at) if isinstance(at, (int, float)) else None
    dur = entry.get("duration_s")
    dur_s = f" {int(dur)}s" if isinstance(dur, int) and not isinstance(dur, bool) and dur >= 0 else ""
    if state == "ok":
        return f"ok{dur_s}", ts
    if allow_missing and state == "missing":
        return "missing", ts
    if state == "failed":
        reason = entry.get("reason")
        word = reason if reason in REASONS else "error"
        return f"failed {word}{dur_s}", ts
    return "unknown", None


_VIEW_STAGES = ("shell", "wait", "receive", "parse", "details", "render")


def _view_seconds(values):
    if not isinstance(values, dict):
        return {}
    return {k: values[k] for k in _VIEW_STAGES if type(values.get(k)) is int and 0 <= values[k] <= 86400}


def record_view(case_dir, timings):
    """Last completed browser view, independent of the latest server read or PDF outcome."""
    seconds = _view_seconds(timings)
    if len(seconds) != len(_VIEW_STAGES):
        return False
    data = _read(case_dir)
    data["view"] = dict(seconds, at=time.time())
    return _write(Path(case_dir), data)


def status_line(case_dir):
    """One sanitized status-bridge line per active case."""
    data = _read(case_dir)
    ws_text, ws_ts = _format_part(data.get("workspace"), allow_missing=False)
    pdf_text, pdf_ts = _format_part(data.get("pdf"), allow_missing=True)
    times = [t for t in (ws_ts, pdf_ts) if t is not None]
    last = _utc(max(times)) if times else "unknown"
    line = f"- Problems: workspace {ws_text}; pdf {pdf_text}; last {last}"
    view = data.get("view")
    seconds = _view_seconds(view)
    if seconds:
        line += f"; view {_utc(view.get('at'))} " + " ".join(f"{k} {v}s" for k, v in seconds.items())
    return line
