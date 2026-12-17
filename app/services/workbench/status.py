"""One outbound status issue. Only structured, allowlisted fields cross the local boundary."""
import hashlib
import re
import shutil
import threading
import time
from datetime import datetime, timezone

from app.config import logger
from voyager import archive, secret_store, updater, voyager_settings
from voyager.sources import github
from voyager.sources.store import open_sources

from . import core, investigations, jobs, sources

INTERVAL = 3600  # same as the beacon; progress/storage alone do not trigger intermediate writes
BUSY = {"queued", "waiting", "running"}
OUTCOME = {"done": "ok", "failed": "failed", "stopped": "stopped", "interrupted": "failed"}
KINDS = {"entities", "network", "reanalysis", "compact", "discard", "rebuild", "structure"}
ERROR_CLASSES = {"OSError", "FileNotFoundError", "PermissionError", "RuntimeError", "ValueError",
                 "MemoryError", "TimeoutError", "TimeoutExpired", "CalledProcessError", "InterruptedError"}


def _utc(value):
    try:
        stamp = (datetime.fromtimestamp(value, timezone.utc) if type(value) in (int, float)
                 else datetime.fromisoformat(value))
        return stamp.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def _job_fields(record):
    state = record.get("status")
    kind = record.get("kind")
    failure = record.get("error_class")
    if failure not in ERROR_CLASSES:
        failure = ("InterruptedError" if state == "interrupted" else
                   "CalledProcessError" if record.get("rc") else "unknown")
    return (kind if kind in KINDS else "job", state, _utc(record.get("started")),
            _utc(record.get("ended")), failure)


def _counts(progress):
    if isinstance(progress, dict):
        done, total = progress.get("done"), progress.get("total")
        if type(done) is int and type(total) is int and 0 <= done <= total and total > 0:
            return f"; progress {done}/{total}"
    return ""


def _enabled(settings):
    return (settings.get("source_repo") if settings.get("posting_enabled") and settings.get("publish_status")
            else None)


def _hash(text):
    return hashlib.sha256(text.encode("utf-8")).digest()


def _without_stamp(body):
    head, sep, tail = body.rpartition("\n\nAs of: ")
    return head if sep and re.fullmatch(r"[0-9T:Z-]+\n", tail) else body


def _no_rate_limit_sleep(_seconds):
    raise github.PostError("rate limited")


class StatusBridge:
    def __init__(self):
        self._lock = threading.Lock()
        self._repo = None
        self._issue = None
        self._event = None
        self._hash = None
        self._refresh_at = 0
        self._retry_at = 0
        self._storage = "Storage: unknown"
        self._update = {}
        self._records = {}

    def _cases(self):
        cases, records = {}, {}
        for meta in core.INV_ROOT.glob("*/investigation.json"):
            case = meta.parent
            rec = archive.frozen(case)
            active, latest, failure, archive_job = [], None, None, None
            for path in (case / "jobs").glob("*/job.json"):
                try:
                    st = path.stat()
                except FileNotFoundError:
                    continue
                stamp = (st.st_mtime_ns, st.st_size)
                cached = self._records.get(path)
                raw = cached[1] if cached is not None and cached[0] == stamp else core._read(path, {})
                if not raw:
                    continue
                records[path] = (stamp, raw)
                if raw.get("status") in BUSY:
                    # Liveness and progress can change even when the runner hasn't rewritten job.json.
                    current = jobs.job_status(case, path.parent.name, tail=0, record=raw)
                    fields = _job_fields(current)
                    kind, status, start, _, _ = fields
                    if status in BUSY:
                        step = _counts(current.get("stage")) or _counts(current.get("progress"))
                        if not step and current.get("steps"):
                            step = _counts({"done": current.get("step"), "total": len(current["steps"])})
                        active.append((kind, status, start, step))
                else:
                    fields = _job_fields(raw)
                kind, status, _, end, error = fields
                if rec and rec.get("job") == path.parent.name:
                    archive_job = status
                if status in OUTCOME and end != "unknown":
                    candidate = (end, path.parent.name, OUTCOME[status])
                    if latest is None or candidate > latest:
                        latest = candidate
                    if OUTCOME[status] == "failed" and (failure is None or candidate > failure[0]):
                        failure = (candidate, error)
            if rec is not None:
                state = ("waiting" if rec.get("waiting") or rec.get("unreadable") else
                         "archiving" if archive_job in BUSY or
                         (rec.get("token") and not rec.get("job") and not rec.get("compaction")) else "archived")
            else:
                state = "waiting" if active and not any(a[1] == "running" for a in active) else "active"
            cases[case.name] = (state, sorted(active), latest, failure)
        self._records = records
        return cases

    def _render(self, store, update_line, cases):
        # The store's installation-specific pseudonym key distinguishes different installs in the same repository.
        marker = store.pseudonym("status", "installation")
        lines = [f"<!-- splunktego:{marker} -->", "# Splunktego status", update_line, self._storage]
        named = sorted((store.pseudonym("investigation", slug), fields) for slug, fields in cases.items())
        for ps, (state, active, last, failure) in named:
            lines.append(f"\n## {ps}: {state}")
            for kind, status, start, progress in active:
                lines.append(f"- {kind}: {status}; start {start}{progress}")
            if last:
                lines.append(f"- Last job: {last[2]}; end {last[0]}")
            if failure:
                lines.append(f"- Last failure class: {failure[1]}")
        return marker, "\n".join(lines)

    def _send(self, gh, repo, marker, content, now):
        if gh.repo_info().get("private") is not True:
            raise github.PostError("private repository required")
        if self._issue is None:
            self._issue = gh.issue_numbers().get(marker)
        if self._issue is not None:
            try:
                previous = gh.issue_info(self._issue).get("body") or ""
            except github.PostError as e:
                if e.status != 404:
                    raise
                previous = ""
            if f"<!-- splunktego:{marker} -->" not in previous.splitlines():
                self._issue = None
                raise github.PostError("status issue marker missing")
            if _hash(_without_stamp(previous)) == _hash(content):
                return self._issue
        # A settings change during discovery/preflight takes effect before any write. A request already in flight
        # cannot safely be cancelled or replayed.
        if _enabled(voyager_settings.load()) != repo:
            return None
        body = f"{content}\n\nAs of: {_utc(now)}\n"
        if self._issue is None:
            self._issue = gh.create_issue("Splunktego status", body)
        else:
            gh.edit_issue(self._issue, body)
        return self._issue

    def tick(self, *, gh=None, now=None, log=None):
        """Called by one background worker, never by a job. No network request on an unchanged snapshot."""
        if not self._lock.acquire(blocking=False):
            return None
        now = time.time() if now is None else now
        log = log or logger.info
        try:
            settings = voyager_settings.load()
            repo = _enabled(settings)
            if repo != self._repo:
                self._repo, self._issue, self._event, self._hash = repo, None, None, None
                self._retry_at = self._refresh_at = 0
            if not repo or now < self._retry_at:
                return None
            d = sources.sources_data_dir()
            # The updater sets `checked` before fetching; only copy the completed check, never wait on it.
            if updater._lock.acquire(blocking=False):
                try:
                    self._update = updater.status.copy()
                finally:
                    updater._lock.release()
            update_line = _update_line(settings, self._update)
            cases = self._cases()
            # Progress is sampled on a state change or the hourly tick, not on every counter increment.
            event = (update_line, {slug: (state, tuple(a[:3] for a in active), last, failure)
                                   for slug, (state, active, last, failure) in cases.items()})
            if event == self._event and now < self._refresh_at:
                return None
            if gh is None:
                token = secret_store.get_secret(d, "github_token")
                if not token:
                    self._retry_at = now + 5
                    return None
                gh = github.GitHub(repo, token, settings.get("proxy_url") or "", settings.get("proxy_user") or "",
                                   secret_store.get_secret(d, "proxy_password") or "", sleep=_no_rate_limit_sleep)
            if now >= self._refresh_at:
                used, _ = investigations._du(core.INV_ROOT)
                free = shutil.disk_usage(d).free
                self._storage = f"Storage: {used // 1048576} MB in investigations; {free // 1048576} MB free"
                self._refresh_at = now + INTERVAL
            store = open_sources(d)
            try:
                marker, content = self._render(store, update_line, cases)
            finally:
                store.close()
            digest = _hash(content)
            if digest == self._hash or self._send(gh, repo, marker, content, now) is not None:
                self._event, self._hash = event, digest
                return self._issue
        except Exception as e:  # noqa: BLE001 - publisher failure never escapes, and text can contain secrets
            self._retry_at = now + INTERVAL
            log(f"Status not sent ({type(e).__name__})")
        finally:
            self._lock.release()
        return None

    def loop(self, stop):
        while not stop.is_set():
            self.tick()
            stop.wait(30)


def _update_line(settings, s):
    sha = updater.running_version().get("sha") or ""
    sha = sha[:8] if re.fullmatch(r"[a-f0-9]{7,64}", sha) else "unknown"
    checked = _utc(s.get("checked"))
    result = ("not checked" if checked == "unknown" else "failed" if s.get("error") else
              "blocked" if s.get("blocked") else "update available" if s.get("behind") else "up to date")
    interval = settings.get("update_interval")
    cadence = f"{interval} min" if type(interval) is int and 5 <= interval <= 1440 else "unknown"
    if settings.get("auto_update") == "off":
        cadence += " (automatic updates off)"
    return f"App: {sha}\nUpdate: {result}; last check {checked}; cadence {cadence}"