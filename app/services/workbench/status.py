"""One outbound status issue. Only structured, allowlisted fields cross the local boundary."""
import hashlib
import re
import shutil
import threading
import time
from datetime import datetime, timezone

from app.config import logger
from voyager import archive, secret_store, updater, voyager_settings
from voyager.sources import github, unread
from voyager.sources.store import open_sources

from . import core, investigations, jobs, sources

INTERVAL = 3600  # same as the beacon; progress/storage alone do not trigger intermediate writes
TITLE = "Splunktego status"
BUSY = {"queued", "waiting", "running"}
OUTCOME = {"done": "ok", "failed": "failed", "stopped": "stopped", "interrupted": "failed"}
KINDS = {"entities", "network", "reanalysis", "compact", "discard", "rebuild", "structure"}
ERROR_CLASSES = {
    "OSError", "PermissionError", "FileNotFoundError", "TimeoutError", "ConnectionError",
    "MemoryError", "MemoryLimit", "CalledProcessError", "ValueError", "KeyError", "RuntimeError",
    "TypeError", "AttributeError", "IndexError", "ZeroDivisionError", "UnboundLocalError",
    "NameError", "ImportError", "AssertionError", "LookupError",
    "JSONDecodeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "OperationalError", "DatabaseError", "IntegrityError", "ProgrammingError",
    "InterfaceError", "DataError", "StoreFailed", "SystemExit",
}


def _mem_suffix(rec):
    """Fixed-word phase/analyzer and numeric peak RSS / CPU from a job/top-up record; never paths or values."""
    from voyager import memguard
    parts = []
    lp = rec.get("limit_phase")
    if isinstance(lp, str) and lp in memguard.ALLOWED_PHASES:
        parts.append(f"phase {lp}")
        la = rec.get("limit_analyzer")
        if isinstance(la, str) and memguard.safe_analyzer(la):
            parts.append(f"analyzer {la}")
    lf = memguard.safe_frames(rec.get("limit_frames"))
    if lf:
        parts.append("at " + " <- ".join(lf))
    peak = rec.get("peak_rss_mb")
    if type(peak) is int and peak >= 0:
        parts.append(f"peak_rss_mb {peak}")
    cpu = rec.get("cpu_s")
    if type(cpu) in (int, float) and cpu >= 0:
        parts.append(f"cpu_s {int(round(cpu))}")
    return ("; " + "; ".join(parts)) if parts else ""


def _resources_line(rec):
    """One allowlisted Resources line (peak MB, total CPU s, top analyzer MB / s) for a job record, or ''."""
    from voyager import memguard
    if not isinstance(rec, dict):
        return ""
    parts = []
    lf = memguard.safe_frames(rec.get("limit_frames"))
    if lf:
        parts.append("at " + " <- ".join(lf))
    peak = rec.get("peak_rss_mb")
    if type(peak) is int and peak >= 0:
        parts.append(f"peak {peak} MB")
    cpu = rec.get("cpu_s")
    if type(cpu) in (int, float) and cpu >= 0:
        parts.append(f"cpu {int(round(cpu))} s")
    by_an = {}
    prss = rec.get("phase_rss_mb")
    if isinstance(prss, dict):
        for k, v in prss.items():
            if not isinstance(k, str) or ":" not in k or type(v) is not int or v < 0:
                continue
            ph, an = k.split(":", 1)
            if ph in memguard.ALLOWED_PHASES and memguard.safe_analyzer(an):
                cur = by_an.setdefault(an, [0, 0.0])
                if v > cur[0]:
                    cur[0] = v
    pcpu = rec.get("phase_cpu_s")
    if isinstance(pcpu, dict):
        for k, v in pcpu.items():
            if not isinstance(k, str) or ":" not in k or type(v) not in (int, float) or v < 0:
                continue
            ph, an = k.split(":", 1)
            if ph in memguard.ALLOWED_PHASES and memguard.safe_analyzer(an):
                cur = by_an.setdefault(an, [0, 0.0])
                cur[1] += float(v)
    if by_an:
        top_an, (top_mb, top_cpu) = max(by_an.items(), key=lambda kv: (kv[1][0], kv[1][1], kv[0]))
        parts.append(f"top analyzer {top_an} {top_mb} MB / {int(round(top_cpu))} s")
    return ("- Resources: " + "; ".join(parts)) if parts else ""


def _timestamp(value):
    try:
        stamp = (datetime.fromtimestamp(value, timezone.utc) if type(value) in (int, float)
                 else datetime.fromisoformat(value))
        return stamp.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _utc(value):
    stamp = _timestamp(value)
    return stamp.isoformat(timespec="seconds").replace("+00:00", "Z") if stamp else "unknown"


def _job_fields(record):
    state = record.get("status")
    kind = record.get("kind")
    failure = record.get("error_class")
    return (kind if kind in KINDS else "job", state, _utc(record.get("started")),
            _timestamp(record.get("ended")), failure if failure in ERROR_CLASSES else None)


def _status_fields(raw):
    """Keep only status fields; active jobs also need runner identity and manifest references for live progress."""
    keys = ("kind", "status", "started", "ended", "error_class", "created", "queued_at",
            "peak_rss_mb", "limit_phase", "limit_analyzer", "limit_frames",
            "cpu_s", "phase_rss_mb", "phase_cpu_s")
    record = {key: raw[key] for key in keys if key in raw}
    if raw.get("status") in BUSY:
        if raw.get('kind') == 'entities':
            meta = raw.get('meta') if isinstance(raw.get('meta'), dict) else {}
            steps = raw.get('steps') or []
            argv = (steps[0].get('argv') or []) if steps else []
            record['subtype'] = ('top-up' if meta.get('topup') else 'account expansion' if meta.get('account_scope')
                                 else 'report' if len(steps) == 1 and (meta.get('report') or 'voyager.analyzers.run' in argv)
                                 else 'search' if 'voyager.pivot_graph' in argv else 'other')
        live = ("pid", "pid_ctime", "runner", "runner_ctime", "runner_worker", "runner_worker_ctime",
                "step", "step_started", "waiting_for_results", "waiting_for_compaction")
        record.update((key, raw[key]) for key in live if key in raw)
        record["steps"] = [{"name": "", "progress": step.get("progress", [])} for step in raw.get("steps", [])]
    return record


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


def _reason(text):
    # Never relay search text, paths, exception details, or even a substring of the stored reason.
    from voyager.topup_legacy import WORDS
    reason = str(text).removeprefix('not updated: ')
    if reason == 'not read: original group membership cannot be proved':
        return 'members'
    if reason == 'not read: legacy import is incomplete or changed':
        return 'import'
    if reason in WORDS:
        return WORDS[reason]
    m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)(?:: |$)', reason)
    if m and m[1] in ERROR_CLASSES:
        return m[1]
    for match, word in (("fewer records", "short"), ("not found again", "missing"), ("unread inputs", "unread"),
                        ("not known", "count"), ("windows", "windows"), ("manifest", "manifest"),
                        ("search changed", "changed"), ("did not reach", "unreached"), ("unfinished", "unfinished"),
                        ("could not be opened", "open"), ("failed while reading", "read"), ("Splunk app", "app"),
                        ("instance", "instance"), ("endpoint", "endpoint"), ("cannot be known", "scope"),
                        ("group search", "export"), ("nothing to read", "current"), ("changed", "changed")):
        if match in str(text):
            return word
    return "other" if text else "none"


_REPORT_STEPS = {
    'starting': 'starting', 'anomalies & timeline': 'timeline', 'reading auth events': 'authentication',
    'model & credentials': 'model', 'window drivers': 'drivers', 'window event kinds': 'kinds', 'episodes': 'episodes',
    'rendering HTML/MD': 'render', 'workspace analyzers': 'workspace', 'HTTP payloads': 'http',
    'PowerShell & Win': 'execution', 'Kerberos & Auth': 'kerberos', 'accounts & graph': 'accounts',
    'evidence chains': 'chains', 'command links': 'commands', 'behaviour': 'behaviour',
    'saving workspace': 'saving', 'writing workbook': 'workbook', 'done': 'publishing',
}


def _report_step(stage):
    if stage in ('Analyzer: reading earlier pulls', 'Reading earlier pulls into the store'):
        return 'import'
    if stage.startswith('Incident report: workbook · '):
        return 'workbook'
    if stage.startswith('Incident report: '):
        return _REPORT_STEPS.get(stage.removeprefix('Incident report: '), 'other')
    return None


# Compaction's stages (voyager.storage_compact) in fixed words; a report check names its report step too
_COMPACT_PHASES = (("network run ", "network runs"), ("legacy parts", "legacy parts"),
                   ("report check ", "report check"), ("checking protected examples", "protected examples"),
                   ("pruning round ", "pruning"), ("returning freed space", "returning freed space"),
                   ("stopping at a safe point", "stopping"), ("recovering interrupted round", "recovering"))


def _compact_phase(case, jid):
    """('; phase <words>[; report step <word>]', '; stage time <utc>') of a running compaction, from one atomic
    stage sample; ('', '') without one."""
    sample = core._read(case / 'jobs' / jid / 'stage.json', {})
    if not isinstance(sample, dict) or not sample.get('stage'):
        return '', ''
    text = str(sample['stage'])[:200]
    phase = next((word for prefix, word in _COMPACT_PHASES if text.startswith(prefix)), 'other')
    detail = f'; phase {phase}'
    if phase == 'report check' and ': ' in text:
        step = _report_step(text.split(': ', 1)[1])
        detail += f'; report step {step}' if step else ''
    return detail, f"; stage time {_utc(sample.get('t'))}"


_SHEETS = {'Findings': 'findings', 'Events': 'events', 'Anomalous windows': 'windows', 'Logon events': 'logons',
           'Entities': 'entities', 'Network findings': 'network', 'Claims': 'claims', 'Long values': 'long'}


def _workbook(case, jid):
    # Read the timestamp and text from the same atomic stage sample, including pre-upgrade workers.
    sample = core._read(case / 'jobs' / jid / 'stage.json', {})
    if not isinstance(sample, dict):
        return '', ''
    m = re.fullmatch(r'Incident report: workbook · ([A-Za-z ]+)(?: \(([0-9]{1,3}(?:,[0-9]{3}){0,5}) rows\))?',
                     str(sample.get('stage'))[:200])
    if not m or m[1] not in _SHEETS:
        return '', ''
    rows = int(m[2].replace(',', '')) if m[2] else 0
    return '; sheet ' + _SHEETS[m[1]], f"; rows {rows}; stage time {_utc(sample.get('t'))}"


def _report_phase(case, jid, current):
    """('; report step <word>[; sheet <word>]', '<counts or rows>; stage time <utc>') of a running report job."""
    sample = core._read(case / 'jobs' / jid / 'stage.json', {})
    if not isinstance(sample, dict) or not sample.get('stage'):
        return '', ''
    rstep = _report_step(str(sample['stage'])[:200])
    if not rstep:
        return '', ''
    detail = '; report step ' + rstep
    if rstep == 'workbook':
        sheet, wprog = _workbook(case, jid)
        if sheet:
            return detail + sheet, wprog
    return detail, _counts(current.get('stage')) + f"; stage time {_utc(sample.get('t'))}"


def _attempt_status(case, jid, raw, current):
    """Only this job's own attempt. Observations never change the runner's authoritative job state."""
    from voyager import jobrun, topup
    key = 'pid' if raw.get('status') != 'queued' else 'runner_worker' if raw.get('runner_worker') else 'runner'
    state = jobrun.launch_state(raw.get(key), jid, raw.get(key + '_ctime')) if raw.get(key) else 'unknown'
    runner = {'ours': 'live', 'gone': 'gone'}.get(state, 'unknown')
    phase, since, lock, detail, progress = 'unknown', 'unknown', 'unknown', '', ''
    try:
        home = topup.home(case, jid)
        record = topup.Record(home / topup.RECORD)
        rec = record.data
        if rec.get('job') == jid:
            held = topup.alive(home) if rec.get('started') else False
            lock = 'held' if held else 'free' if rec.get('started') else 'not started'
            if held:
                stage = current.get('stage') or {}
                step = _report_step(stage.get('stage', ''))
                if rec.get('phase') == 'local report' or (rec.get('outcome') and step):
                    phase = 'local report'
                    detail = '; report step ' + (step or 'unknown')
                    progress = _counts(stage)
                    if step == 'workbook':
                        sheet, progress = _workbook(case, jid)
                        detail += sheet
                elif not rec.get('outcome') and rec.get('admitted'):
                    phase = 'export'
                    done, total = record.progress()
                    progress = _counts({'done': done, 'total': total})
                elif rec.get('waiting'):
                    phase = 'waiting'
                if phase == rec.get('phase'):
                    since = _utc(rec.get('phase_started'))
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return (f'; phase {phase}; phase start {since}; runner {runner}; attempt {lock}{detail}', progress)


def _origin_storage(rec):
    """Only fixed words and counts. Older workers have window progress but no size samples."""
    plan, pulls, stats = (rec.get(k) if isinstance(rec.get(k), dict) else {} for k in ('plan', 'pulls', 'storage'))
    admitted = 'yes' if rec.get('admitted') is True else 'no' if rec.get('admitted') is False else 'unknown'
    windows = 'unknown'
    if plan and all(type(n) is int and n >= 0 for n in plan.values()):
        done = [pulls.get(run, {}).get('done', 0) for run in plan]
        if all(type(n) is int and n >= 0 for n in done):
            windows = f'{sum(done)}/{sum(plan.values())}'
    text = f'- Origin storage: admitted {admitted}; windows {windows}'
    for key in ('starts', 'ends', 'db-delta', 'wal-max', 'window-db-max', 'window-wal-max'):
        n = stats.get(key)
        if type(n) is not int or (stats.get('incomplete') and key not in ('starts', 'ends')):
            n = 'unknown'
        text += f'; {key} {n}'
    return text


def _topup_lines(case):
    """Last attempt per typed module. Counts are pulls, not windows or jobs; fetched can also be gapped."""
    from voyager import topup
    from . import topups
    try:
        attempts = topups._attempts(case)
        if not attempts:
            return []
        rev = topup.revision(case / "entities")
        # Bounded header of the currently published HTML, independent of the last attempt and later local retries.
        published = topup.published_rev(case / 'entities') or "unknown"
        lines = []
        for name in sorted(set(topups._typed()) | {"origins"}):  # installed modules and the process-only top-up
            rec = next((r for _, r in reversed(attempts) if name in r.get("names", [])), None)
            if rec is None:
                continue
            outcome = rec.get("outcome")
            if outcome not in ("ok", "partial", "refused", "failed", "stopped", "archived"):
                outcome = "unknown"  # no terminal record does not imply a live job
            removed = 0
            planned = fetched = gapped = "unknown"
            missing = legacy = 'unknown'
            reasons = set()
            modules, pulls = rec.get("modules"), rec.get("pulls")
            if isinstance(modules, dict) and isinstance(pulls, dict) and isinstance(rec.get("plan"), dict):
                runs = [run for run, names in modules.items() if name in names]
                planned = len(runs)
                if runs and all(type(pulls.get(r, {}).get(k)) is bool for r in runs for k in ('missing_node', 'legacy')):
                    missing = sum(pulls[r]['missing_node'] for r in runs)
                    legacy = sum(pulls[r]['legacy'] for r in runs)
                fetched = gapped = 0
                for run in runs:
                    p = pulls.get(run, {})
                    fetched += p.get("exported") is True
                    unit = p.get("units", {}).get(name, "")
                    if unit.startswith("not updated"):
                        if _reason(unit) == 'removed-slot':
                            removed += 1
                            continue
                        gapped += 1
                        reasons.add(_reason(unit))
            if outcome in ("refused", "failed") or not reasons:
                reasons.add(_reason(rec.get("reason")))
            extra = f'removed {removed}; ' if removed else ''
            if removed and outcome == 'partial' and not gapped:
                outcome = 'removed'
            result = rec.get('report_result')
            if result not in ('published', 'deferred', 'failed'):
                result = 'unknown'
            error = rec.get('report_error')
            err_cls = error.split(':', 1)[0].strip() if isinstance(error, str) else ''
            category = f' ({err_cls})' if result == 'failed' and err_cls in ERROR_CLASSES else ''
            mem_info = _mem_suffix(rec)
            lines.append(f"- Top-up {name}: {outcome}; planned {planned}; fetched {fetched}; gapped {gapped}; {extra}"
                         f"reason {','.join(sorted(reasons))}{mem_info}; topup_rev {rev if type(rev) is int else 'unknown'}"
                         f"; missing-node {missing}; legacy {legacy}; attempt local report {result}{category}; report_rev {published}")
            if name == 'origins':
                lines.append(_origin_storage(rec))
        from voyager import survivor_pulls as sp
        counts = sp.summary(case / 'entities')
        if rev is None or counts.get('revision') != rev:
            counts = {}
        last = next((r for _, r in reversed(attempts) if sp.NAME in r.get('names', [])), {})
        if counts or last:
            state = last.get('outcome')
            if state not in ('ok', 'partial', 'failed', 'stopped', 'refused', 'archived'):
                state = 'unknown'
            pulls = last.get('pulls') or {}
            fetched = sum(p.get('exported') is True for p in pulls.values())
            lines.append(f"- Remaining: removed pulls {counts.get('removed', 'unknown')}; "
                         f"survivor windows covered {counts.get('covered', 'unknown')}; "
                         f"uncovered {counts.get('uncovered', 'unknown')}; "
                         f"unverified pulls {counts.get('unknown', 'unknown')}; new pulls fetched {fetched}; "
                         f"attempt {state}; reason {_reason(last.get('reason'))}")
        return lines
    except (OSError, ValueError, TypeError, AttributeError):
        return ["- Top-up: unknown"]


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
            undated = {state: 0 for state in OUTCOME}
            for path in (case / "jobs").glob("*/job.json"):
                try:
                    st = path.stat()
                except FileNotFoundError:
                    continue
                stamp = (st.st_mtime_ns, st.st_size)
                cached = self._records.get(path)
                if cached is not None and cached[0] == stamp:
                    raw = cached[1]
                else:
                    parsed = core._read(path, {})
                    if not parsed:
                        continue
                    raw = _status_fields(parsed)
                records[path] = (stamp, raw)
                if raw.get("status") in BUSY or raw.get("kind") == "compact":
                    # Liveness, progress and Compact's separate outcome may change without a job.json rewrite.
                    current = jobs.job_status(case, path.parent.name, tail=0, record=raw)
                    fields = _job_fields({**current, "error_class": raw.get("error_class")})
                    kind, status, start, _, _ = fields
                    if status in BUSY:
                        detail = '; subtype ' + raw['subtype'] if raw.get('subtype') else ''
                        if raw.get('subtype') == 'top-up':
                            phase, step = _attempt_status(case, path.parent.name, raw, current)
                            detail += phase
                        elif raw.get('subtype') == 'report' and status == 'running':
                            phase, rprog = _report_phase(case, path.parent.name, current)
                            if phase:
                                detail += phase
                                step = rprog
                            else:
                                step = _counts(current.get("stage")) or _counts(current.get("progress"))
                                if not step and current.get("steps"):
                                    step = _counts({"done": current.get("step"), "total": len(current["steps"])})
                        else:
                            step = _counts(current.get("stage")) or _counts(current.get("progress"))
                            if not step and current.get("steps"):
                                step = _counts({"done": current.get("step"), "total": len(current["steps"])})
                            if kind == "compact" and status == "running":
                                # after the last counted item a long final step must read differently from a
                                # stall: the phase in fixed words, its own count only, and when the stage changed
                                phase, stamp = _compact_phase(case, path.parent.name)
                                detail += phase
                                step = _counts(current.get("stage")) + stamp
                        active.append((kind, status, start, detail, step))
                else:
                    fields = _job_fields(raw)
                kind, status, _, end, error = fields
                if rec and rec.get("job") == path.parent.name:
                    archive_job = status
                if status in OUTCOME:
                    if end is None or raw.get("status") in BUSY:
                        # An inferred terminal state has no verified end or class for this launch.
                        undated[status] += 1
                        continue
                    candidate = (end, path.parent.name, OUTCOME[status])
                    if latest is None or candidate > latest[:3]:
                        latest = (*candidate, _resources_line(raw))
                    if OUTCOME[status] == "failed" and (failure is None or candidate > failure[0]):
                        failure = (candidate, error, _mem_suffix(raw))
            df = core._read(case / "entities" / "digest_report_failure.json", {})
            if isinstance(df, dict) and df.get("error_class") in ERROR_CLASSES:
                dend = _timestamp(df.get("ended"))
                if dend is not None:
                    cand = (dend, "digest", "failed")
                    if failure is None or cand > failure[0]:
                        failure = (cand, df["error_class"], _mem_suffix(df))
            if rec is not None:
                state = ("waiting" if rec.get("waiting") or rec.get("unreadable") else
                         "archiving" if archive_job in BUSY or
                         (rec.get("token") and not rec.get("job") and not rec.get("compaction")) else "archived")
            else:
                state = "waiting" if active and not any(a[1] == "running" for a in active) else "active"
            cases[case.name] = (state, sorted(active), latest, failure, undated, case)
        self._records = records
        return cases

    def _render(self, store, update_line, cases, watchdog_line=""):
        # The store's installation-specific pseudonym key distinguishes different installs in the same repository.
        marker = store.pseudonym("status", "installation")
        lines = [f"<!-- splunktego:{marker} -->", f"# {TITLE}", update_line, self._storage]
        if watchdog_line:
            lines.append(watchdog_line)
        from voyager.sources import delivery
        lines.append(delivery.pending(store))
        lines.append('Beacon: ' + delivery.progress('beacon'))
        from voyager import workslot
        lines.append(workslot.status_line(core.INV_ROOT))
        named = sorted((store.pseudonym("investigation", slug), fields) for slug, fields in cases.items())
        for ps, (state, active, last, failure, undated, case) in named:
            lines.append(f"\n## {ps}: {state}")
            for kind, status, start, detail, progress in active:
                lines.append(f"- {kind}: {status}; start {start}{detail}{progress}")
            if last:
                end = last[0].isoformat().replace("+00:00", "Z")
                lines.append(f"- Last job: {last[2]}; end {end}")
                if len(last) > 3 and last[3]:
                    lines.append(last[3])
            lines.append(delivery.line(store, ps))
            lines.extend(_topup_lines(case))
            if state in ('active', 'waiting') and archive.frozen(case) is None:
                lines.append(unread.line(case / 'entities'))
                from . import problems
                lines.append(problems.status_line(case))
            from voyager.analyzers.incident.command_proof import status_line
            if proof := status_line(case / "entities"):
                lines.append(proof)
            if total := sum(undated.values()):
                lines.append(f"- Ended at unknown time: {total} (interrupted {undated['interrupted']}, "
                             f"stopped {undated['stopped']})")
            if failure and failure[1]:
                lines.append(f"- Last failure class: {failure[1]}{failure[2] if len(failure) > 2 else ''}")
        return marker, "\n".join(lines)

    def _send(self, gh, repo, marker, content, now):
        expected = f"{gh.base}/repos/{repo}".lower()
        first_line = f"<!-- splunktego:{marker} -->"

        def matches(row):
            body = row.get("body")
            return (row.get("title") == TITLE and isinstance(body, str)
                    and body.partition("\n")[0].removesuffix("\r") == first_line)

        def issue_number(row):
            number = row.get("number")
            if (not matches(row) or "pull_request" in row or type(number) is not int or number <= 0
                    or str(row.get("repository_url", "")).lower() != expected):
                raise github.PostError("status issue identity mismatch")
            return number

        def private_repo():
            info = gh.repo_info(strict=True) or {}
            repo_id = info.get("id")
            if (info.get("private") is not True or str(info.get("full_name", "")).lower() != repo.lower()
                    or type(repo_id) is not int or repo_id <= 0):
                raise github.PostError("private repository required")
            return repo_id

        repo_id = private_repo()
        if self._issue is None:
            self._issue = next((issue_number(row) for row in gh.issues(strict=True) if matches(row)), None)
        if self._issue is not None:
            row = gh.issue_info(self._issue, strict=True)
            if issue_number(row) != self._issue:
                raise github.PostError("status issue number mismatch")
            if _hash(_without_stamp(row["body"])) == _hash(content):
                return self._issue
        body = f"{content}\n\nAs of: {_utc(now)}\n"
        # Discovery can take multiple requests; recheck privacy immediately before the final settings/read-write edge.
        if private_repo() != repo_id:
            raise github.PostError("status repository identity changed")
        if _enabled(voyager_settings.load()) != repo:
            return None
        if self._issue is None:
            self._issue = issue_number(gh.create_issue_info(TITLE, body, strict=True) or {})
        elif issue_number(gh.edit_issue(self._issue, body, strict=True) or {}) != self._issue:
            raise github.PostError("status issue number mismatch")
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
            # apply() holds the check lock throughout installation; expose only its live boolean.
            update_line = _update_line(settings, {**self._update, "applying": updater.status.get("applying")})
            watchdog_line = _watchdog_line()
            cases = self._cases()
            # Progress is sampled on a state change or the hourly tick, not on every counter increment.
            event = (update_line, watchdog_line, {slug: (state, tuple(a[:4] for a in active), last, failure, undated)
                                                  for slug, (state, active, last, failure, undated, _) in cases.items()})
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
                marker, content = self._render(store, update_line, cases, watchdog_line)
            finally:
                store.close()
            digest = _hash(content)
            if digest == self._hash or self._send(gh, repo, marker, content, now) is not None:
                self._event, self._hash = event, digest
                return self._issue
        except Exception as e:  # noqa: BLE001 - publisher failure never escapes, and text can contain secrets
            self._issue = None
            self._retry_at = now + INTERVAL
            log(f"Status not sent ({type(e).__name__})")
        finally:
            self._lock.release()
        return None

    def loop(self, stop):
        while not stop.is_set():
            self.tick()
            stop.wait(30)


def _watchdog_line():
    from voyager import watchdog
    return watchdog.status_line()


def _update_line(settings, s):
    sha = updater.running_version().get("sha") or ""
    sha = sha[:8] if re.fullmatch(r"[a-f0-9]{7,64}", sha) else "unknown"
    checked = _utc(s.get("checked"))
    mode = settings.get("auto_update")
    applying = mode == "apply" and voyager_settings.env("VOYAGER_CHILD") == "1"
    result = ("installing" if s.get("applying") else "install failed" if s.get("install_failed") else
              "not checked" if checked == "unknown" else "check failed" if s.get("error") else
              "blocked" if s.get("blocked") else "waiting for compaction" if applying and s.get("hold_reason") else
              "update available" if s.get("behind") else "up to date")
    interval = settings.get("update_interval")
    cadence = f"{interval} min" if type(interval) is int and 5 <= interval <= 1440 else "unknown"
    if mode == "off":
        cadence += " (automatic updates off)"
    elif mode == "check":
        cadence += " (check only)"
    elif mode == "apply":
        cadence += " (automatic install)" if applying else " (no supervisor)"
    return f"App: {sha}\nUpdate: {result}; last check {checked}; cadence {cadence}"