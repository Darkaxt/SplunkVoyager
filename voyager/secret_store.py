"""Q5: the few secrets Voyager keeps (GitHub token, proxy password), DPAPI-protected in `<data>/secrets.json`.

Values are written here and read by the code that uses them; no route returns them, the pages only learn whether
one is set. (Not named `secrets.py`: scripts run from this folder would shadow Python's own `secrets` module.)
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from voyager import cookie_crypt
from voyager import common

NAMES = ("github_token", "proxy_password")
VERSION = 1


def _path(data_dir) -> Path:
    return Path(data_dir) / "secrets.json"


def _load(data_dir) -> dict:
    try:
        d = json.loads(_path(data_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if int(d.get("version") or 0) > VERSION:
        raise RuntimeError("secrets.json is from a newer Voyager")
    return dict(d.get("values") or {})


def _save(data_dir, values: dict):
    p = _path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": VERSION, "values": values}, indent=2), encoding="utf-8")
    cookie_crypt.owner_only(tmp)
    common.replace_retry(tmp, p)
    cookie_crypt.owner_only(p)


def _check(name):
    if name not in NAMES:
        raise ValueError(f"unknown secret {name!r}")


def set_secret(data_dir, name: str, value: str):
    _check(name)
    values = _load(data_dir)
    if value:
        values[name] = cookie_crypt.protect(str(value))
    else:
        values.pop(name, None)
    _save(data_dir, values)


def clear_secret(data_dir, name: str):
    set_secret(data_dir, name, "")


def get_secret(data_dir, name: str) -> str | None:
    _check(name)
    v = _load(data_dir).get(name)
    return cookie_crypt.unprotect(v) if v else None


def has_secret(data_dir, name: str) -> bool:
    _check(name)
    return bool(_load(data_dir).get(name))


def status(data_dir) -> dict:
    values = _load(data_dir)
    return {n: bool(values.get(n)) for n in NAMES}
