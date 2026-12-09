"""Helpers every part of Voyager shares (A2): timestamp parsing to epoch, SPL quoting, atomic JSON files, and the
version of the investigation and job JSON (U1)."""
import json
import math
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

FORMAT_VERSION = 1          # investigation.json and job.json; files without a version are Releases 1-4 (0)

_NUM = re.compile(r"[+-]?\d+(\.\d+)?")
_FRACTION = re.compile(r"(\.\d{6})\d+")
_HHMM = re.compile(r"(.*[+-]\d\d)(\d\d)$")


def to_epoch(v, naive="utc"):
    """Seconds since the epoch, or None. Numbers and numeric strings are epoch seconds; ISO 8601 text may end in Z,
    +HH:MM or +HHMM and carry any number of fraction digits. A time without an offset is UTC, or local time with
    naive="local" (times a person typed)."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) else None
    if not isinstance(v, str):
        return None
    s = v.strip()
    if not s:
        return None
    if _NUM.fullmatch(s):
        return float(s)
    s = _FRACTION.sub(r"\1", s).replace("Z", "+00:00")
    m = _HHMM.match(s)
    if m and ":" not in s[-6:]:                     # +0000 -> +00:00
        s = f"{m.group(1)}:{m.group(2)}"
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc) if naive == "utc" else d.astimezone()
    return d.timestamp()


def spl_quote(s):
    """A value as one SPL string literal: it can never become SPL syntax."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def replace_retry(tmp, dst, tries=40, wait=0.25):
    """os.replace, retried while another process holds the destination (Windows refuses to replace an open file).
    Never writes over the file in place: a reader would see it half written."""
    for i in range(tries):
        try:
            os.replace(tmp, dst)
            return
        except PermissionError:
            if i == tries - 1:
                Path(tmp).unlink(missing_ok=True)
                raise PermissionError(f"could not replace {dst}: the file stayed in use") from None
            time.sleep(wait)


def write_json_atomic(path, obj, indent=2, **dump_kw):
    """Write JSON to a temporary file of this writer beside the target, then replace the target whole."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    try:
        tmp.write_text(json.dumps(obj, indent=indent, **dump_kw), encoding="utf-8")
        replace_retry(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def read_json(path, default=None):
    """A JSON file, or default when it does not exist."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def check_version(obj, what):
    """The format version of a stored investigation or job; one written by a newer Voyager is refused."""
    v = int((obj or {}).get("version") or 0)
    if v > FORMAT_VERSION:
        raise ValueError(f"{what} was written by a newer Voyager (format {v}); update Voyager to open it")
    return v
