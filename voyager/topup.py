"""Auto top-up (round 4): the store is the only truth of what a top-up still has to read, and the one admission.

Which pulls of a case's group searches the named typed modules read again (a module added, or its selection changed
since: plan), what is left after (left, reasons), whether a module positively wants it (wanted), and whether the
case's own Splunk instance carries it (check_instance). Nothing here is saved by a reader: every answer is computed
from the store (mapper.db), the case's files and the settings. The store's top-up revision (revision, topup_rev)
counts every committed change of evidence or completeness a top-up made; the published report says which revision
it was written from (published_rev), so a committed unit reaches the report through a local refresh only.

The job's record (Record, entities/topup/<id>/topup.json) is the attempt's own: its transport, its replay folders and their
progress, its outcome. A job-control Stop marker (stop.json beside it) is written by the owner's Stop before the
job is revoked or ended. One case at a time: the runner holds an attempt lock (its own job), then the machine's
top-up lock, then the case's entities lock, never waiting while it holds a case lock (acquire)."""
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

UNREAD = ("error", "oversized", "invalid_encoding", "not_read", "lacking")      # analyzers.base.UNREAD's views
KINDS = ("windows", "pulls", "not_updated", "unread", "failed")
REV_TABLE = "CREATE TABLE IF NOT EXISTS topup_rev(id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL)"


def _rows(con, q, args=()):
    try:
        return con.execute(q, args).fetchall()
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):
            return []
        raise


def _versions(con, name):
    try:
        return {(r, int(n)): int(v) for r, n, v in con.execute(
            "SELECT run, n, ver FROM an_win WHERE analyzer = ?", (name,))}
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):
            return {}
        if "no such column" not in str(e):
            raise
        return {(r, int(n)): 1 for r, n in con.execute("SELECT run, n FROM an_win WHERE analyzer = ?", (name,))}


def _open(ed):
    db = Path(ed) / "mapper.db"
    return sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=5) if db.is_file() else None


def module(name):
    """The installed typed module of that name (working, typed), or None: an unavailable module is unknown."""
    from voyager import analyzers
    a = analyzers.installed().get(name)
    return a if a is not None and not getattr(a, "broken", False) and getattr(a, "consumes", None) else None


def _state(con, name):
    """(failed runs, {gap run: reason}) of a module."""
    failed = {r for (r,) in _rows(con, "SELECT DISTINCT run FROM an_cov WHERE analyzer = ? AND view = 'failed'",
                                  (name,))}
    gaps = dict(_rows(con, "SELECT run, reason FROM an_gap WHERE analyzer = ?", (name,)))
    return failed, gaps


def _group_raw(run):
    parts = run.split("/")
    return len(parts) == 4 and parts[0] == "groups" and parts[2] == "raw" and all(parts)


def _committed_raw(con):
    # Older stores can have the pull ledger but no corresponding parser stamps.
    return {(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM pull_window") if _group_raw(r)}


# Only add a reason here when a new implementation can actually handle it. Unrelated commits do not retry.
RECOVERY = {"not read: the pull is unfinished or holds an earlier version's files": 1,
            "not read: the group search did not reach this pull": 1,
            "not read: original group membership cannot be proved": 2,
            "not read: legacy import is incomplete or changed": 2}


def recovery(ed, name):
    """Stable identity of each recoverable skip for this code revision, independent of job history."""
    con = _open(ed)
    if con is None:
        return {}
    try:
        return {r: [reason, RECOVERY[reason], at] for r, reason, at in _rows(
            con, 'SELECT run, reason, at FROM an_gap WHERE analyzer=?', (name,)) if reason in RECOVERY}
    finally:
        con.close()


def _size_skips(con, name):
    # Only the previous reader wrote this marker for Actions. The complete pull
    # is the smallest recoverable unit: coverage never held individual row IDs.
    if name != 'actions':
        return set()
    return {r for (r,) in _rows(con, "SELECT run FROM an_cov WHERE analyzer='actions' "
                               "AND view='oversized' AND n>0")}


def plan(ed, names):
    """{run: [module, ...]}: the pulls of group searches (groups/<gid>/raw/<pull>) with a committed window a named
    module did not measure under its current selection, and those modules: the pull is the unit, its current
    windows read again with it. A pull the module failed in or could not update (an_gap) is not planned again except for RECOVERY (left
    counts it); single-value searches (seeds/) and pulls without window records are never a top-up's. An unavailable
    module plans nothing (unknown, never done: left says so)."""
    con = _open(ed)
    if con is None:
        return {}
    out = {}
    try:
        windows = {(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers") if _group_raw(r)}
        windows.update(_committed_raw(con))
        for name in names:
            a = module(name)
            if a is None:
                continue
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, a.name)
            failed, gaps = _state(con, a.name)
            skipped = _size_skips(con, a.name)
            # A historical count authorizes its own pull only, never an unrelated
            # unstamped pull. Ordinary selection upgrades need their usual proof.
            if skipped:
                due = skipped.intersection(run for run, _ in _committed_raw(con)) - failed - set(gaps)
                for r in due:
                    out.setdefault(r, set()).add(a.name)
                if due or not _ordinary_need(ed, a.name):
                    continue
            for r in {r for r, n in windows if r not in failed and (r not in gaps or gaps[r] in RECOVERY)
                      and ver.get((r, n)) != cur}:
                out.setdefault(r, set()).add(a.name)
    finally:
        con.close()
    return {r: sorted(ns) for r, ns in sorted(out.items())}


def windows(ed, runs):
    """{run: [window n, ...]}: the committed windows of each pull (pull_window), the ones its replay exports."""
    con = _open(ed)
    if con is None:
        return {r: [] for r in runs}
    try:
        got = {}
        for r, n in _rows(con, "SELECT run, n FROM pull_window"):
            got.setdefault(r, []).append(int(n))
    finally:
        con.close()
    return {r: sorted(got.get(r, [])) for r in runs}


def left(ed, names, *, unread_by_view=None):
    """What the named modules still lack, by kind, each counted in its own unit (R7):
    - "windows": windows not measured under the current selection, in pulls not otherwise accounted for (any search);
    - "pulls": an earlier version's pulls, with no window records, not measured under it;
    - "not_updated": pulls a top-up could not update (an_gap; reasons()), what they held kept;
    - "unread": records the modules hold as not read (a family failed, too large, no family, lacking fields);
    - "failed": pulls a module failed in.
    All zero when nothing is left. None when it cannot be known (#149): a named module unavailable here, or no
    store to read: never zero."""
    out = dict.fromkeys(KINDS, 0)
    mods = [module(n) for n in names]
    if any(a is None for a in mods):
        return None
    try:
        con = _open(ed)
    except sqlite3.Error:
        return None
    if con is None:
        return None
    win, pulls, gap, bad, unread = set(), set(), set(), set(), 0
    try:
        every = {(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers")}
        every.update(_committed_raw(con))
        legacy = {r for (r,) in _rows(con, "SELECT run FROM run_parsers")} - {r for r, _ in every}
        for a in mods:
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, a.name)
            failed, gaps = _state(con, a.name)
            other = failed | set(gaps)
            win |= {w for w in every if w[0] not in other and ver.get(w) != cur}
            pulls |= {r for r in legacy - other if not any(v == cur for (vr, _), v in ver.items() if vr == r)}
            gap |= set(gaps)
            bad |= failed
            for view, n in _rows(con, f"SELECT view,sum(n) FROM an_cov WHERE analyzer = ? AND view IN "
                                 f"({','.join('?' * len(UNREAD))}) GROUP BY view", (a.name, *UNREAD)):
                unread += n
                if unread_by_view is not None:
                    unread_by_view[view] = unread_by_view.get(view, 0) + n
    except sqlite3.Error:
        return None
    finally:
        con.close()
    out.update(windows=len(win), pulls=len(pulls), not_updated=len(gap), unread=int(unread), failed=len(bad))
    return out


def reasons(ed, names):
    """{reason: pulls}: why the pulls left not updated were not (an_gap)."""
    con = _open(ed)
    if con is None:
        return {}
    got = set()
    try:
        for name in names:
            got |= set(_state(con, name)[1].items())
    finally:
        con.close()
    out = {}
    for _, why in got:
        out[why] = out.get(why, 0) + 1
    return out


# ---------------------------------------------------------------------------------------------- the revision
def revision(ed):
    """The store's top-up revision (ADD-1): 0 without a store, a table or a row."""
    try:
        con = _open(ed)
        if con is None:
            return 0
        try:
            row = _rows(con, "SELECT n FROM topup_rev WHERE id = 1")
        finally:
            con.close()
    except sqlite3.Error:
        return None  # not the same as a store that has never been updated
    return int(row[0][0]) if row else 0


def bump(con):
    """One more committed change of report-visible evidence or completeness, in the caller's transaction."""
    con.execute(REV_TABLE)
    con.execute("INSERT INTO topup_rev (id, n) VALUES (1, 1) ON CONFLICT (id) DO UPDATE SET n = n + 1")


def published_rev(ed):
    """The top-up revision the published report was written from (its header): 0 when it says none."""
    import re
    from voyager import published
    try:
        with published.path(ed, "incident_report.html").open("rb") as fh:
            m = re.search(rb'<meta name="voyager-evidence" content="(\d+)">', fh.read(4096))
    except OSError:
        return 0
    return int(m[1]) if m else 0


# ---------------------------------------------------------------------------------------------- admission
def endpoint(base):
    """An instance's endpoint as compared (R6, A2): scheme and host case-insensitive; port and path as written."""
    from urllib.parse import urlsplit
    u = urlsplit(str(base).strip())
    return f"{u.scheme.lower()}://{u.netloc.lower()}{u.path.rstrip('/')}"


def _arg(argv, name):
    from voyager import rebuild
    return rebuild._arg(list(argv or ()), name)


def recorded(d):
    """{(endpoint, locale, app or None)}: where the case's own searches went, as their jobs' argv and its groups'
    saved transports say (an app left out is the one each pull's manifest records)."""
    from voyager import common
    d, out = Path(d), set()
    jobs = d / "jobs"
    for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
        job = common.read_json(jd / "job.json", {}) or {}
        if job.get("kind") != "entities" or (job.get("meta") or {}).get("topup"):
            continue
        for step in job.get("steps") or []:
            argv = step.get("argv") or []
            if "voyager.pivot_graph" in argv and _arg(argv, "--base"):
                out.add((endpoint(_arg(argv, "--base")), _arg(argv, "--locale"), _arg(argv, "--app")))
    groups = (common.read_json(d / "entities" / "case.json", {}) or {}).get("groups") or {}
    for g in groups.values():
        t = g.get("rebuild_transport") if isinstance(g, dict) else None
        if isinstance(t, dict) and t.get("base"):
            out.add((endpoint(t["base"]), t.get("locale"), t.get("app")))
    return out


def transport(d):
    """The top-up's --base/--locale/--max-jobs[/--app] argv for the case's own instance, found by its exact name in
    Settings (never the default instance), or None when it is not there."""
    from voyager import common, voyager_settings
    s = voyager_settings.load()
    name = (common.read_json(Path(d) / "investigation.json", {}) or {}).get("instance")
    inst = next((i for i in s.get("instances") or [] if name and i.get("name") == name), None)
    if inst is None or not inst.get("base"):
        return None
    argv = ["--base", inst["base"], "--locale", inst.get("locale") or "en-US",
            "--max-jobs", str(s.get("max_jobs") or 2)]
    return argv + (["--app", inst["app"]] if inst.get("app") else [])


def check_instance(d, argv, app=None):
    """Why the top-up's search may not go where `argv` (--base/--locale/--app) sends it, or None (D3): the case's
    instance (by exact name) must still be in Settings and be what argv says; the searches the case recorded must
    have gone to that one endpoint and locale; and the app must be the pull's own (`app`: its manifest's effective
    app, read for a search whose argv left the app out). Missing or conflicting evidence refuses; nothing falls
    back to a default. With `app` None (the page's preview) the recorded apps are compared with argv's only."""
    from voyager import common, voyager_settings
    try:
        name = (common.read_json(Path(d) / "investigation.json", {}) or {}).get("instance")
        inst = next((i for i in voyager_settings.load().get("instances") or []
                     if name and i.get("name") == name), None)
        if inst is None or not inst.get("base"):
            return "its Splunk instance is no longer in Settings"
        base, locale, want = _arg(argv, "--base"), _arg(argv, "--locale"), _arg(argv, "--app")
        if not base or endpoint(base) != endpoint(inst["base"]) or locale != (inst.get("locale") or "en-US") \
                or want != (inst.get("app") or None):
            return "its Splunk instance or options changed since it was queued"
        got = recorded(d)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
        return f"its searches' instance cannot be read ({e})"
    if not got:
        return "its searches recorded no Splunk endpoint"
    if {(e, lo) for e, lo, _ in got} != {(endpoint(base), locale)}:
        return "its Splunk instance now points elsewhere than its searches went"
    apps = {a or app for _, _, a in got}
    if app is not None and (apps != {app} or (want and want != app)):
        return "its searches used another Splunk app"
    if app is None and want and apps - {None} - {want}:
        return "its searches used another Splunk app"
    return None


def app_error(app):
    if not isinstance(app, str) or not app.strip():
        return "its search's Splunk app is not recorded"
    return None


def preview(d, argv, runs):
    """Check every planned pull's effective app without authenticating or reopening the store."""
    from voyager import common
    why = check_instance(d, argv)
    if why:
        return why
    checked, missing = set(), None
    root = (Path(d) / "entities").resolve()
    for run in runs:
        try:
            path = (root / run / "manifest.json").resolve()
            if not path.is_relative_to(root):
                return "its search's manifest is outside the case"
            app = common.read_json(path, {}).get("app")
        except (OSError, ValueError, AttributeError):
            missing = "its search's manifest cannot be read"
            continue
        if isinstance(app, str) and app in checked:
            continue
        if app_error(app):
            missing = app_error(app)
            continue
        why = check_instance(d, argv, app)
        if why:
            return why
        checked.add(app)
    return None if checked else missing


def _missing_launch_input(ed, a, *, require_target):
    """An unstamped raw window and positive case evidence, never a saved report warning."""
    con = _open(ed)
    if con is None:
        return False
    try:
        versions = _versions(con, a.name)
        if not any(versions.get(w) != a.selection_version for w in _committed_raw(con)):
            return False
        if not require_target:
            return True
        return retained_target(con)
    finally:
        con.close()


def retained_target(con):
    """Actual target fields or a retained raw sample, regardless of launch measurement version."""
    from voyager import report_scope
    from voyager.analyzers.incident import kerberos
    for (fields,) in con.execute("SELECT fields FROM kind_fam WHERE fam = 'windows' AND action = '4648'"):
        target = report_scope._fields(fields).get("target_server")
        if isinstance(target, str) and target.strip() not in ("", "-"):
            return True
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_sample'").fetchone():
        return False
    return any(kerberos.explicit_target(raw) for (raw,) in con.execute("SELECT raw FROM auth_sample"))


def _ordinary_need(ed, name):
    return applicability(Path(ed).parent, name, size_recovery=False)[1] is True


def applicability(d, name, *, size_recovery=True):
    """(applicable, needs measurement). Current stamps do not imply every input was readable."""
    from voyager import report_scope
    from voyager.analyzers import incident
    scopes = [s for s in incident.REPORT_SCOPE.values() if report_scope.valid(s) and s.get("analyzer") == name]
    if not scopes:
        return False, False
    try:
        if size_recovery and name == 'actions':
            from contextlib import closing
            con = _open(Path(d) / 'entities')
            if con is not None:
                with closing(con):
                    if _size_skips(con, name):
                        return (True, True) if module(name) else (None, None)
        got = report_scope.facts(d)
        if got is None:
            return None, None
        scopes = [s for s in scopes if report_scope._applies(got, s)]
        if not scopes and name != "actions":
            return False, False
        a = module(name)
        if a is None:
            return None, None
        ev = [report_scope._evidence(d, s) for s in scopes]
        if name == "actions" and _missing_launch_input(Path(d) / "entities", a, require_target=True not in ev):
            return True, True
        if True not in ev:
            return (None, None) if None in ev else (False, False)
        return True, report_scope._unmeasured(d, a)
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return None, None


def wanted(d, name):
    return applicability(d, name)[1]


# ---------------------------------------------------------------------------------------------- the job's record
RECORD, STOP = "topup.json", "stop.json"


def home(d, jid):
    """Attempt state belongs to the case, never to its removable Jobs view."""
    import re
    if not re.fullmatch(r"entities-[0-9]{8}-[0-9]{6}(?:-[0-9]+)?", jid or ""):
        raise ValueError("bad top-up id")
    return Path(d) / "entities" / "topup" / jid


def claimable(rec):
    """The parent may spend longer than the launch grace waiting for compaction."""
    from voyager import jobrun
    if rec.get("started") or rec.get("outcome"):
        return False
    if rec.get("runner"):
        return jobrun.launch_state(rec["runner"], rec["job"], rec.get("runner_ctime")) != "gone"
    return time.time() - rec.get("queued", 0) <= jobrun.QUEUED_GRACE_S


class Record:
    """The attempt's own record (entities/topup/<id>/topup.json), written whole (a new file replaced) by the app when it
    queues the job (names, selections, transport) and then by the runner alone: "attempt" (its unique id), "rev0"
    (the store's revision at admission), "admitted", "plan" ({run: windows}), "pulls" ({run: {"dir", "windows",
    "done", "exported", "units"}}), "sids" (searches still running when a replay was removed), "outcome" ("ok",
    "partial", "refused", "failed", "stopped", "archived"; None while it runs or when it died) and "reason".
    "rev" grows with every save: the page's revision of its progress."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = {}
        try:
            got = json.loads(self.path.read_text(encoding="utf-8"))
            self.data = got if isinstance(got, dict) else {}
        except (OSError, ValueError):
            pass
        self.data.setdefault("pulls", {})

    def save(self, **kv):
        self.data.update(kv)
        self.data["rev"] = int(self.data.get("rev") or 0) + 1
        from voyager.common import write_json_atomic
        write_json_atomic(self.path, self.data, indent=1, sort_keys=True)

    def pull(self, run, rdir, wins):
        self.data["pulls"].setdefault(run, {}).update(dir=str(rdir), windows=len(wins), done=0, exported=False, units={})
        self.save()

    def window(self, run):
        """One more window of the pull's replay durably written (its file whole): progress as it is exported."""
        p = self.data["pulls"][run]
        p["done"] = min(int(p.get("done") or 0) + 1, int(p.get("windows") or 0))
        self.save()

    def unit(self, run, name, status):
        self.data["pulls"].setdefault(run, {}).setdefault("units", {})[name] = status
        self.save()

    def _live(self, folder):
        m = Path(folder) / "manifest.json"
        try:
            return [str(w["sid"]) for w in json.loads(m.read_text(encoding="utf-8")).get("windows") or []
                    if w.get("sid") and w.get("state") in ("running", "downloading")]
        except (OSError, ValueError, AttributeError, TypeError):
            return []

    def drop(self, run):
        """The pull's replay removed after its last consumer: the searches its manifest still says are running are
        kept first (sids), so a Stop can still cancel them."""
        from voyager import archive
        p = self.data["pulls"].get(run) or {}
        if p.get("dir"):
            live = self._live(p["dir"])
            if live:
                self.data["sids"] = sorted(set(self.data.get("sids") or []) | set(live))
                self.save()
            folder = Path(p["dir"])
            if self.data.get("job"):
                expected = self.path.parents[2] / run / ".topup"
                if (folder.parent != expected or not folder.name.startswith(self.data["job"] + "-")
                        or folder.resolve() != expected.resolve() / folder.name
                        or not expected.resolve().is_relative_to(self.path.parents[2].resolve())
                        or (self.data.get("attempt") and folder.name != self.data["attempt"])):
                    raise ValueError("not this attempt's replay")
            # Replays are flat. Give Archive a turn between files, never between the check
            # and an unlink. An interruption leaves the original locator for Unarchive.
            d = self.path.parents[3] if self.path.parents[1].name == "topup" else self.path.parent
            try:
                for file in folder.iterdir():
                    with archive.held(d) as frozen:
                        if frozen is not None:
                            return
                        file.unlink(missing_ok=True)
            except FileNotFoundError:
                pass  # no folder yet, or a crash after rmdir
            except OSError:
                return  # retry after exit; do not recurse into unexpected directories
            with archive.held(d) as frozen:
                if frozen is not None:
                    return
                try:
                    folder.rmdir()
                except FileNotFoundError:
                    pass
                except OSError:
                    return
                try:
                    folder.parent.rmdir()  # only when empty; a sibling may belong to another attempt
                except OSError:
                    pass
                p["dir"] = None
                self.save()

    def sids(self):
        """[sid]: the searches of this attempt's own replays still running on Splunk (its manifests, and the ones
        kept when a replay was removed)."""
        out = list(self.data.get("sids") or [])
        for p in self.data["pulls"].values():
            if p.get("dir"):
                out += self._live(p["dir"])
        return sorted(set(out))

    def progress(self):
        """(done, total): windows durably exported and units read, of the attempt's plan."""
        done = total = 0
        for run, n in (self.data.get("plan") or {}).items():
            p = self.data["pulls"].get(run) or {}
            names = len((self.data.get("modules") or {}).get(run, self.data.get("names") or ()))
            total += int(n) + names
            done += int(p.get("done") or 0) + len(p.get("units") or {})
        return done, total


def stopped(jd):
    """The owner's Stop of this job (its job-control marker)."""
    return (Path(jd) / STOP).is_file()


def mark_stop(jd):
    """Record the owner's Stop before the job is revoked or ended (ADD-2): durable, never waiting on SQLite."""
    p = Path(jd) / STOP
    tmp = p.with_name(STOP + ".tmp")
    tmp.write_text(json.dumps({"by": "owner", "at": time.time()}), encoding="utf-8")
    os.replace(tmp, p)


# ---------------------------------------------------------------------------------------------- the locks
class Busy(RuntimeError):
    """The lock is held by a live process."""


class Stopped(RuntimeError):
    """The attempt was stopped (the owner's Stop, the case archived) while it waited or before an export."""


class Refused(RuntimeError):
    """Dispatch refused the attempt (its instance, app or module): it latches until the owner resumes it."""


class StoreFailed(RuntimeError):
    """The store could not record what the attempt found (a gap it could not write): failed, never a success."""


def _lock_fd(path):
    from voyager import jobrun
    fd = os.open(path, os.O_CREAT | os.O_RDWR)
    if not jobrun._try_lock(fd):
        os.close(fd)
        return None
    return fd


def _free(fd, note=None):
    from voyager import jobrun
    try:
        if note is None:
            os.ftruncate(fd, 0)
        jobrun._unlock(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _note(fd, text):
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, text.encode())


@contextmanager
def attempt_lock(jd):
    """The attempt's own lock (entities/topup/<id>/topup.lock), held by its runner for its whole life: free means no process
    of it is alive (the system releases it at exit, a forced kill included). Busy when it is held."""
    Path(jd).mkdir(parents=True, exist_ok=True)
    fd = _lock_fd(Path(jd) / "topup.lock")
    if fd is None:
        raise Busy("a runner of this attempt is still alive")
    try:
        yield
    finally:
        _free(fd, note=False)


def alive(jd):
    """Whether a process of the attempt still holds its lock (a probe: the lock is released at once)."""
    p = Path(jd) / "topup.lock"
    if not p.is_file():
        return False
    fd = _lock_fd(p)
    if fd is None:
        return True
    _free(fd, note=False)
    return False


def acquire(d, jid, stop, waiting=None, pause=1.0):
    """The machine's top-up lock (<investigations>/.topup.lock), then the case's entities lock, each tried without
    waiting: a busy case lock releases the machine's lock and tries again later, so a ready case is never kept
    waiting behind a busy one and no case lock is held while waiting (Risk 3). `stop()` is asked before every try
    and after the last: a reason raises Stopped. `waiting(why)` is told once. Returns the two locks (release)."""
    d = Path(d)
    told = False
    while True:
        why = stop()
        if why:
            raise Stopped(why)
        g = _lock_fd(d.parent / ".topup.lock")
        if g is not None:
            c = _lock_fd(d / ".entities.lock")
            if c is not None:
                why = stop()
                if why:
                    _free(c)
                    _free(g)
                    raise Stopped(why)
                _note(g, f"{os.getpid()} {d.name}/{jid}")
                _note(c, f"{os.getpid()} {jid}")
                return [g, c]
            _free(g, note=False)
            reason = "waiting for another job of this investigation"
        else:
            reason = "waiting behind another investigation's update"
        if waiting is not None and not told:
            waiting(reason)
            told = True
        time.sleep(pause)


def release(locks, which=None):
    """Release the locks acquire() returned (`which`: 0 the machine's only, keeping the case's)."""
    for i, fd in enumerate(list(locks)):
        if fd is not None and (which is None or which == i):
            _free(fd)
            locks[i] = None
