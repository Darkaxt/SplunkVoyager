"""Per-pull launch coverage and local command proof for explicit credential events."""
import sqlite3
from collections import defaultdict
from pathlib import Path

from .command_binding import CONFLICT, Probe, UNDATED


def _rows(con, q, missing=None):
    try:
        return con.execute(q).fetchall()
    except sqlite3.OperationalError:
        return missing


NO_MATCH = "no matching launch in the pulled data"
REBUILD = "incomplete process launch history"      # the words saved rows are shown with (summaries.command_history)
NO_COVERAGE = "no process-launch coverage for this host and time in the collected data"
INCOMPLETE = "launch coverage unavailable; the local records could not be verified"
ENDED = "the process with this ID had ended before this event and no later launch is in the pulled data"
# why a launch found is not confirmed as the event's process (the link is kept, said as not confirmed)
Q_REBUILD = "incomplete launch history between the two events"
Q_INCOMPLETE = INCOMPLETE
Q_HOLE = "part of the time between the launch and this event has no process-launch coverage"


REPLAY = "the evidence update could not replace this pull; previous records kept"
READ = "the process analyzer failed while reading this pull"
LARGE = "an older size limit skipped records in this pull"
PARSE = "some records in this pull could not be parsed"


class _Span:
    """What the pulled windows say about the time between a launch (or the last end) and an event, from the store's
    window metadata (never a rescan). A window is [earliest, latest); it bears on [lo, t] when it starts at or before
    t and ends after lo. Per window, in start order, the furthest end of any window so far read under another
    selection ("old") and of any read incompletely ("part"), and the merged spans: each question is a bisect.
    - old: the window was read before the store kept launches (no actions an_win row, the pull not known to have
      failed), under another selection (an_win.ver other than the actions analyzer's selection_version, the rule
      Analyzer.coverage() applies), or in a store from before an_win.ver: a rebuild gives what is kept now;
    - part: the window's pull could not keep all it read (the store failed in it, or a family failed on a record
      or found it too large), or what the store says about it cannot be read now.
    Without a store (events given directly) nothing is said: no gap but NO_MATCH or ENDED, no qualification."""

    def __init__(self, windows=(), broken=False, store=False, reason=None):
        import bisect
        self._bisect = bisect.bisect_right
        self.store, self.broken, self.reason = store, broken, reason
        self.starts, self.old_end, self.part_end, self.spans = [], [], [], []
        old_e = part_e = float("-inf")
        for a, b, part, old in sorted(windows):
            self.starts.append(a)
            old_e = max(old_e, b) if old else old_e
            part_e = max(part_e, b) if part else part_e
            self.old_end.append(old_e)
            self.part_end.append(part_e)
            if self.spans and a <= self.spans[-1][1]:
                self.spans[-1][1] = max(self.spans[-1][1], b)
            else:
                self.spans.append([a, b])
        self.span_starts = [s[0] for s in self.spans]

    def _covered(self, lo, t):
        j = self._bisect(self.span_starts, lo) - 1
        return j >= 0 and t < self.spans[j][1]

    def _bad(self, lo, t):
        if self.broken:
            return UNDATED if self.reason == UNDATED else INCOMPLETE
        i = self._bisect(self.starts, t) - 1
        if i < 0:
            return None
        return REBUILD if self.old_end[i] > lo else self.reason if self.part_end[i] > lo else None

    def gap(self, lo, t, ended):
        """Why an event at t has no launch running: no window holds t; else a window since the last end (lo, -inf
        without one) needs a rebuild or was incomplete; else the process ended, or there is no launch."""
        if self.store and not self.broken and not self._covered(t, t):
            return NO_COVERAGE
        return (self._bad(lo, t) if self.store else None) or (ENDED if ended else NO_MATCH)

    def qualify(self, lt, t):
        """Why the launch at lt is not confirmed as the event's process at t, else None: every window bearing on
        [lt, t] read under this selection and whole, and the time covered without a hole."""
        if not self.store:
            return None
        bad = self._bad(lt, t)
        if bad:
            return Q_REBUILD if bad == REBUILD else bad
        return None if self._covered(lt, t) else Q_HOLE


class _Coverage:
    """Use the event's own pull, not the union of every search covering the same clock time."""
    def __init__(self, *, store=False, broken=False, runs=None, failure=None):
        self.probe = Probe()
        self.probe.failure = failure
        self.runs = runs or {}
        self.removed = set()
        self.inside = self.unknown = 0
        self.launch_hosts = set()
        self.buckets = defaultdict(int)
        self.default = _Span(store=store, broken=broken or len(self.runs) > 1)
        if len(self.runs) == 1:
            self.default = next(iter(self.runs.values()))

    def launched(self, host, pid):
        self.probe.launch(host, pid)
        # Bounded negative evidence. On overflow never assert that a host had no indexed launch.
        if self.launch_hosts is not None:
            self.launch_hosts.add(host)
            if len(self.launch_hosts) > 50000:
                self.launch_hosts = None

    def unresolved(self, run, t, *, host=None, pid=None, times=(), reason=None, ended=False):
        self.probe.miss(self, run, host, pid, t, times, reason, ended)
        # Count once per event, before candidate expansion and before its pull identity is discarded.
        span = self.runs.get(run)
        if not span or t is None or not span._covered(t, t):
            self.unknown += 1
        elif run in self.removed:
            self.inside += 1
        bucket = 'other'
        if reason == 'no process id':
            bucket = 'no-pid'
        elif reason == CONFLICT:
            bucket = 'other'  # before the launch stream is complete, absence is not evidence
        elif t is None:
            bucket = 'time-lost'
        elif host and self.launch_hosts is not None and host not in self.launch_hosts and not times:
            bucket = 'no-host-launch'
        elif times and span and span.starts and times[-1] < span.starts[0] and span._covered(t, t):
            bucket = 'pre-window'
        elif times and reason != 'launch without a command line':
            bucket = 'rejected'
        self.buckets[bucket] += 1

    def for_run(self, run):
        if not run:
            return self.default
        return self.runs.get(run) or _Span(store=True, broken=True)

    def gap(self, lo, t, ended):
        return self.default.gap(lo, t, ended)

    def qualify(self, lt, t):
        return self.default.qualify(lt, t)


def _launch_coverage(ed, read_failed=False):
    """The coverage of the pulled windows (_Coverage). A store from before an_win (or its ver column) reads as old;
    a failed read of what it says reads as incomplete, never as an exception or a rebuild."""
    if ed is None:
        return _Coverage()
    from voyager import mapper_store
    from voyager.analyzers.actions import ANALYZER
    db = mapper_store.path(ed)
    if not db.is_file():
        return _Coverage(store=True, failure='open-error')
    try:
        con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
    except sqlite3.Error:
        return _Coverage(broken=True, store=True, failure='open-error')
    try:
        # a failed read (None) is never an empty one: the coverage it would give is unknown, so incomplete
        tables = _rows(con, "SELECT name FROM sqlite_master WHERE type = 'table'")
        cols = _rows(con, "PRAGMA table_info(an_win)") if tables is not None else None
        if cols is None or ("pull_window",) not in tables:
            return _Coverage(store=True, broken=True, failure='schema-error')
        # a legacy store (no an_win, or none with ver) was read before the selection was versioned: every window
        # is old; otherwise what an_cov cannot say makes every window incomplete
        legacy = "ver" not in {r[1] for r in cols}
        measured = "0" if legacy else ("EXISTS (SELECT 1 FROM an_win a WHERE a.analyzer = 'actions' AND a.run = w.run "
                                       f"AND a.n = w.n AND a.ver = {int(ANALYZER.selection_version)})")
        # Stage 1 stores hourly counts, not events. It cannot cover a launch or require an Actions stamp.
        # Match only the discovery path: a raw pull can itself be named stage1.
        windows = _rows(con, f"SELECT w.earliest, w.latest, w.run, {measured} FROM pull_window w WHERE "
                             "NOT ((w.run GLOB 'groups/*/stage1' OR "
                             "w.run GLOB 'seeds/*/stage1') AND w.run NOT GLOB '*/*/*/*')")
        incomplete = [] if legacy else _rows(con, "SELECT DISTINCT run, view FROM an_cov WHERE analyzer = 'actions' AND view "
                                                  "IN ('failed', 'error', 'oversized', 'invalid_encoding') AND n > 0")
        # a pull a top-up could not update (#149, R4): incomplete by run, whatever its window stamps say
        gaps = [] if ("an_gap",) not in tables else _rows(con, "SELECT run, reason FROM an_gap WHERE analyzer = 'actions'")
    except sqlite3.Error:
        windows = None
    finally:
        con.close()
    if windows is None:
        return _Coverage(broken=True, store=True, failure='window-error')
    if incomplete is None or gaps is None:
        return _Coverage(store=True, broken=True, failure='coverage-error' if incomplete is None else 'gap-error')
    issues = defaultdict(set)
    for run, view in incomplete:
        issues[run].add({"failed": READ, "error": PARSE, "invalid_encoding": PARSE, "oversized": LARGE}[view])
    for run, _ in gaps:
        issues[run].add(REPLAY)
    by_run = defaultdict(list)
    undated = {}
    for a, b, run, measured in windows:
        if a is None or b is None:
            undated[run] = ('undated-gap' if REPLAY in issues[run] else 'undated-old'
                            if not measured or undated.get(run) == 'undated-old' else 'undated-current')
            by_run.setdefault(run, [])
            continue
        bad = bool(issues.get(run))
        by_run[run].append((float(a), float(b), bad, not bad and not measured))
    from voyager.topup_legacy import REMOVED
    result = _Coverage(store=True, broken=read_failed, runs={
        run: _Span(spans, store=True, broken=read_failed or run in undated,
                   reason=UNDATED if run in undated else "; ".join(sorted(issues[run])))
        for run, spans in by_run.items()})
    result.probe.undated = undated
    result.removed = {run for run, reason in gaps if reason == REMOVED}
    return result


def unmatched(row, host, pid, t, reason, candidates=()):
    """Keep the rejected launch separate from command evidence, with no raw event text."""
    items = row.setdefault("unmatched", {})
    for launch in candidates or (None,):
        lt, cmd, ref = (launch[0], launch[2], launch[4]) if launch else (None, "", "")
        key = (host, pid, reason, lt, ref)
        item = items.setdefault(key, {"host": host, "pid": pid, "event_t": t, "reason": reason,
                                      "launch_t": lt, "command": cmd, "count": 0})
        item["event_t"] = min(t, item["event_t"])
        item["count"] += 1
