"""Self-update from the git checkout this app runs from.

check()  - git fetch; how many commits behind, and whether an update can be applied safely
apply()  - fast-forward to the upstream branch; reinstall dependencies if requirements.lock changed
Only fast-forwards a clean checkout: local edits to tracked files, another branch or diverged history
mean nothing is touched. Everything is logged; a failed check (no network, no git) is not an error.
Dependencies come only from requirements.lock, with pip --require-hashes (every file's sha256 pinned). With
the setting update_require_signed, a new version is installed only if `git verify-commit` accepts its commit.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]          # the repository root
STATE = HERE / "data" / "update_state.json"     # last applied update (for rollback) and skipped commits
RESTART_CODE = 42                               # exit code of the server asking its supervisor to restart it

status = {"enabled": False, "checked": None, "behind": 0, "current": None, "upstream": None, "error": None,
          "blocked": None, "can_force": False, "missing": 0, "applying": False, "log": []}
_lock = threading.Lock()
_state_lock = threading.RLock()
_version_cache = None
_REL_RE = re.compile(r"\bRelease\s+([0-9]+(?:\.[0-9]+)*)\b", re.I)


def running_version(refresh=False):
    """Cached metadata of the currently running checkout: {sha, updated, release, subject, behind, checked}."""
    global _version_cache
    if _version_cache is None or refresh:
        info = {"sha": "", "updated": "", "release": "", "subject": ""}
        if is_checkout():
            try:
                line = _git("log", "-1", "--format=%h|%ci|%s", timeout=10)
                parts = line.split("|", 2)
                if len(parts) == 3:
                    sha, dt, subj = parts
                    m = _REL_RE.search(subj)
                    info = {
                        "sha": sha.strip(),
                        "updated": dt.strip()[:16],
                        "release": f"v{m.group(1)}" if m else "",
                        "subject": subj.strip(),
                    }
            except (RuntimeError, OSError, subprocess.TimeoutExpired):
                pass
        _version_cache = info
    return {**_version_cache, "behind": int(status.get("behind") or 0), "checked": status.get("checked") or ""}


def running_build():
    """Short git sha of the currently running checkout, or empty string when unknown."""
    return (running_version().get("sha") or "").strip()


def _git(*args, timeout=60, strip=True):
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000        # CREATE_NO_WINDOW
    r = subprocess.run(["git", "-C", str(HERE), *args], capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, **kw)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip()
                           else f"git {args[0]} failed")
    return r.stdout.strip() if strip else r.stdout


def _dirty_state():
    """Classify tracked working-tree changes as (missing_only_paths, other_dirty_lines).

    An unstaged deletion (` D <path>`) with zero modifications or staged changes happens when host AV
    quarantines or removes a tracked file; it is not a local edit by the user.
    """
    raw = _git("status", "--porcelain", "--untracked-files=no", strip=False)
    missing, other = [], []
    for line in raw.splitlines():
        if not line:
            continue
        if len(line) >= 3 and line[:3] == " D ":
            missing.append(line[3:].strip())
        else:
            other.append(line)
    return missing, other


def _note(msg, log=None):
    status["log"] = (status["log"] + [f"{datetime.now():%Y-%m-%d %H:%M} {msg}"])[-20:]
    if log:
        log(msg)


def read_state(*, strict=False):
    with _state_lock:
        try:
            state = json.loads(STATE.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise ValueError("invalid updater state: expected a JSON object")
            return state
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            if strict:
                raise
            return {}


def write_state(**kv):
    with _state_lock:
        s = read_state(strict=True)
        s.update(kv)
        STATE.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(s, indent=2), encoding="utf-8")
        tmp.replace(STATE)


def _save_check_status(**values):
    # Status diagnostics must not stop checks or an otherwise safe update if storage is unavailable.
    try:
        write_state(**values)
    except (OSError, ValueError):
        pass


def is_checkout():
    return (HERE / ".git").exists()


def check(fetch=True, *, manual=False):
    """Refresh `status`. Returns the number of commits the checkout is behind (0 if it can't tell)."""
    with _lock:
        status["error"] = status["blocked"] = None
        status["install_failed"] = False
        status["can_force"] = False
        status["missing"] = 0
        status["checked"] = datetime.now().isoformat(timespec="seconds")
        if manual:
            _save_check_status(last_manual_check=status["checked"])
        if not is_checkout():
            status["error"] = "not a git checkout (installed from a zip?): updating needs `git clone`"
            return 0
        try:
            if fetch:
                _git("fetch", "--quiet", "origin", timeout=120)
            status["current"] = _git("rev-parse", "--short", "HEAD")
            try:
                status["upstream"] = _git("rev-parse", "--short", "@{u}")
            except RuntimeError:
                status["blocked"] = "the current branch has no upstream branch"
                return 0
            behind = int(_git("rev-list", "--count", "HEAD..@{u}") or 0)
            ahead = int(_git("rev-list", "--count", "@{u}..HEAD") or 0)
            status["behind"] = behind
            missing, other = _dirty_state() if behind else ([], [])
            status["missing"] = len(missing)
            if behind and ahead:
                status["blocked"] = f"local commits not on GitHub ({ahead}): update by hand"
                status["can_force"] = True
            elif behind and other:
                status["blocked"] = "files of the app were edited locally: update by hand (git stash / git pull)"
                status["can_force"] = True
            elif behind and _git("rev-parse", "@{u}") in read_state(strict=True).get("skip", []):
                status["blocked"] = "this version failed to start before and was rolled back"
            return behind
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            status["error"] = f"update check failed: {e}"
            return 0


LOCK = HERE / "requirements.lock"               # generated by tools/lock_requirements.py


def _req_hash():
    try:
        return hashlib.sha256(LOCK.read_bytes()).hexdigest()
    except OSError:
        return ""


def _require_signed():
    try:
        from voyager import voyager_settings
        return bool(voyager_settings.load().get("update_require_signed"))
    except Exception:
        return False


def apply(log=print, require_signed=None, force=False):
    """Fast-forward to upstream (or reset tracked files when force=True on explicit user request).
    Returns True when the code changed (the server must restart).
    require_signed: None reads the update_require_signed setting."""
    behind = check(fetch=False)
    if not behind:
        return False
    if status["blocked"] and not (force and status.get("can_force")):
        return False
    if require_signed is None:
        require_signed = _require_signed()
    with _lock:
        status["applying"] = True
        try:
            old, req = _git("rev-parse", "HEAD"), _req_hash()
            new = _git("rev-parse", "@{u}")
            if require_signed:
                try:
                    _git("verify-commit", new)
                except RuntimeError as e:
                    status["blocked"] = f"the new version {new[:7]} is not signed by a trusted key"
                    status["can_force"] = False
                    _note(f"update to {new[:7]} refused: update_require_signed is on and git verify-commit "
                          f"does not accept it ({e})", log)
                    return False
            missing, other = _dirty_state()
            if force:
                _git("reset", "--hard", "--quiet", "@{u}")
                _note(f"reset and updated {old[:7]} -> {new[:7]}", log)
            elif other:
                status["blocked"] = "files of the app were edited locally: update by hand (git stash / git pull)"
                status["can_force"] = True
                return False
            elif missing:
                _git("merge-base", "--is-ancestor", "HEAD", "@{u}")
                _git("reset", "--hard", "--quiet", "@{u}")
                _note(f"updated {old[:7]} -> {new[:7]} (restored {len(missing)} missing tracked file(s))", log)
            else:
                _git("merge", "--ff-only", "--quiet", "@{u}")
                _note(f"updated {old[:7]} -> {new[:7]}", log)
            if _req_hash() != req:
                _note("requirements.lock changed: installing", log)
                r = subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--require-hashes",
                                    "-r", str(LOCK)], capture_output=True, text=True, timeout=900)
                if r.returncode != 0:
                    _git("reset", "--hard", "--quiet", old)
                    write_state(skip=read_state().get("skip", []) + [new])
                    status.update(install_failed=True, error="Dependency installation failed; restored the previous version.")
                    _note(f"pip install failed, back to {old[:7]}: {(r.stderr or r.stdout).strip()[-300:]}", log)
                    return False
            write_state(previous=old, applied=new, applied_at=time.time())
            status["behind"] = 0
            status["blocked"] = None
            status["can_force"] = False
            status["missing"] = 0
            running_version(refresh=True)
            return True
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            status.update(install_failed=True, error="Update installation failed. See the update log.")
            _note(f"update failed: {e}", log)
            return False
        finally:
            status["applying"] = False


def rollback(log=print):
    """After a restart that failed right after an update: back to the previous commit, skip the broken one."""
    s = read_state()
    if not s.get("previous") or time.time() - s.get("applied_at", 0) > 300:
        return False
    try:
        _git("reset", "--hard", "--quiet", s["previous"])
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
        log(f"rollback failed: {e}")
        return False
    write_state(skip=s.get("skip", []) + [s["applied"]], previous=None, applied=None, applied_at=0)
    log(f"the update to {s['applied'][:7]} did not start: rolled back to {s['previous'][:7]}; "
        f"that version will be skipped")
    return True


def confirm_started():
    """The updated server is up: forget the rollback point."""
    if read_state().get("previous"):
        write_state(previous=None, applied_at=0)


hold_hook = None           # () -> bool: True while work an update must not interrupt runs (storage compaction)
holding = threading.Event()  # set while an update waits for that work; the work yields at its next safe point
HOLD_POLL = 30             # seconds between looks while an update waits
HOLD_MAX = 5 * 60          # at most one minimum check interval; detached workers keep their locks


_wake = threading.Event()


def settings_changed():
    """Wake the scheduler after the new settings have been saved."""
    _wake.set()


def _timestamp(seconds=0):
    return datetime.fromtimestamp(time.time() + seconds).isoformat(timespec="seconds")


def _work_is_busy():
    try:
        return hold_hook is not None and bool(hold_hook())
    except Exception:  # a broken hook never blocks updates
        return False


def loop(request_restart, log, mode, interval_min):
    """Check on one deadline and reconsider pending automatic applies on another."""
    from voyager import voyager_settings

    next_check = time.monotonic() + 30 if mode != "off" else None  # let the server start first
    status["hold_reason"] = None
    _save_check_status(next_check=_timestamp(30) if next_check is not None else None, hold_reason=None)
    hold_started = hold_poll = None

    def cancel_hold():
        nonlocal hold_started, hold_poll
        if holding.is_set():
            holding.clear()
            status["hold_reason"] = None
            _save_check_status(hold_reason=None)
        hold_started = hold_poll = None

    while True:
        woke = _wake.is_set()
        if woke:
            _wake.clear()
        try:
            s = voyager_settings.load()
            mode, interval_min = s.get("auto_update", mode), s.get("update_interval", interval_min)
            status["enabled"] = mode != "off"
            if mode != "apply":
                cancel_hold()
            if mode == "off":
                if next_check is not None:
                    next_check = None
                    _save_check_status(next_check=None)
                _wake.wait()
                continue

            now = time.monotonic()
            if woke or next_check is None or now >= next_check:
                interval = max(5, int(interval_min)) * 60
                next_check = now + interval
                _save_check_status(last_auto_check=_timestamp(), next_check=_timestamp(interval))
                behind = check()
                now = time.monotonic()
                if behind and not status["blocked"]:
                    if hold_started is None:
                        _note(f"{behind} new commit(s) on GitHub", log)
                        if mode == "apply":
                            hold_started = hold_poll = now
                elif not status["error"]:
                    cancel_hold()

            # A save during a fetch must take effect before deciding whether to install.
            if _wake.is_set():
                continue
            if hold_started is not None and (hold_poll is None or now >= hold_poll):
                first = not holding.is_set()
                holding.set()    # compaction yields; new work cannot start while we wait
                busy = _work_is_busy()
                if busy and now - hold_started < HOLD_MAX:
                    if first:
                        reason = f"Waiting for compaction to yield; update proceeds within {HOLD_MAX // 60} minutes."
                        status["hold_reason"] = reason
                        _save_check_status(hold_reason=reason)
                        _note(reason, log)
                    hold_poll = min(now + HOLD_POLL, hold_started + HOLD_MAX)
                else:
                    if busy:
                        _note("storage compaction still running after the longest wait: updating now", log)
                    # A settings save can happen while the compaction hook is running.
                    if _wake.is_set():
                        continue
                    if voyager_settings.load().get("auto_update", mode) != "apply":
                        cancel_hold()
                        continue
                    if _wake.is_set():
                        continue
                    status["hold_reason"] = None
                    if apply(log):
                        _save_check_status(hold_reason=None)
                        request_restart()  # holding stays set: nothing starts before the restart
                        return
                    cancel_hold()

            deadline = min(next_check, hold_poll) if hold_poll is not None else next_check
            _wake.wait(max(0, deadline - time.monotonic()))
        except Exception as e:  # never let the updater take the server down
            cancel_hold()
            status["error"] = str(e)
            _wake.wait(HOLD_POLL)
