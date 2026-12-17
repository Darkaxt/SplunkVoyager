"""Auto top-up (round 3): which pulls of a case's group searches the named typed modules read again (a module added,
or its selection changed since), what is left after, and the replay a top-up reads. One unit is a pull and a
module, read again all or nothing (mapper_store.topup_unit): the pull's committed windows are exported once into a
replay of their own (ReplayFiles, outside SQLite), then read locally once per module. The job's record (Record)
holds the replays, the transport and each unit's outcome."""
import json
import os
import sqlite3
from pathlib import Path

UNREAD = ("error", "oversized", "not_read", "lacking")      # analyzers.base.UNREAD's views
KINDS = ("windows", "pulls", "not_updated", "unread", "failed")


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
    return sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True) if db.is_file() else None


def _modules(names):
    """The named modules a top-up can read for: installed, working, typed."""
    from voyager import analyzers
    installed = analyzers.installed()
    for name in names:
        a = installed.get(name)
        if a is not None and not getattr(a, "broken", False) and getattr(a, "consumes", None):
            yield a


def _state(con, name):
    """(failed runs, {gap run: reason}) of a module."""
    failed = {r for (r,) in _rows(con, "SELECT DISTINCT run FROM an_cov WHERE analyzer = ? AND view = 'failed'",
                                  (name,))}
    gaps = dict(_rows(con, "SELECT run, reason FROM an_gap WHERE analyzer = ?", (name,)))
    return failed, gaps


def plan(ed, names):
    """{run: [module, ...]}: the pulls of group searches (groups/<gid>/raw/<pull>) with a committed window a named
    module did not measure under its current selection, and those modules. A pull the module failed in or could not
    update (an_gap) is not planned again (no automatic retry: the owner's rebuild reads it); single-value searches
    (seeds/) and pulls without window records stay to be rebuilt."""
    con = _open(ed)
    if con is None:
        return {}
    out = {}
    try:
        windows = [(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers WHERE run LIKE 'groups/%'")]
        for a in _modules(names):
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, a.name)
            failed, gaps = _state(con, a.name)
            for r in {r for r, n in windows if r not in failed and r not in gaps and ver.get((r, n)) != cur}:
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


def left(ed, names):
    """What the named modules still lack, by kind, each counted in its own unit (R7):
    - "windows": windows not measured under the current selection, in pulls not otherwise accounted for (any search);
    - "pulls": an earlier version's pulls, with no window records, not measured under it;
    - "not_updated": pulls a top-up could not update (an_gap; reasons()), what they held kept;
    - "unread": records the modules hold as not read (a family failed, too large, no family, lacking fields);
    - "failed": pulls a module failed in.
    All zero when nothing is left."""
    out = dict.fromkeys(KINDS, 0)
    con = _open(ed)
    if con is None:
        return out
    win, pulls, gap, bad, unread = set(), set(), set(), set(), 0
    try:
        every = [(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers")]
        legacy = {r for (r,) in _rows(con, "SELECT run FROM run_parsers")} - {r for r, _ in every}
        for a in _modules(names):
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, a.name)
            failed, gaps = _state(con, a.name)
            other = failed | set(gaps)
            win |= {w for w in every if w[0] not in other and ver.get(w) != cur}
            pulls |= {r for r in legacy - other if not any(v == cur for (vr, _), v in ver.items() if vr == r)}
            gap |= set(gaps)
            bad |= failed
            unread += sum(n for (n,) in _rows(
                con, f"SELECT coalesce(sum(n), 0) FROM an_cov WHERE analyzer = ? AND view IN ({','.join('?' * len(UNREAD))})",
                (a.name, *UNREAD)))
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
        for a in _modules(names):
            got |= set(_state(con, a.name)[1].items())
    finally:
        con.close()
    out = {}
    for _, why in got:
        out[why] = out.get(why, 0) + 1
    return out


def unread(ed, names):
    """Everything left() counts, summed: 0 when nothing is left."""
    return sum(left(ed, names).values())


# ---------------------------------------------------------------------------------------------- the replay
class ReplayFiles:
    """The export's sink for a replay: each window of the pull written to a file of its own (r<replay n>-w<pull n>
    .jsonl, through a .part file replaced whole at the window's end), outside SQLite. `owner` maps the bounds of
    each pull window exported to its number in the pull."""

    def __init__(self, rdir, owner):
        self.dir = Path(rdir)
        self.owner = {(float(e), float(lt)): int(n) for (e, lt), n in owner.items()}
        self.fh = self.part = None

    def done(self, rn):
        return any(self.dir.glob(f"r{int(rn)}-w*.jsonl"))

    def file(self, pulln):
        got = sorted(self.dir.glob(f"r*-w{int(pulln)}.jsonl"))
        return got[0] if got else None

    def begin(self, w):
        key = (float(w["earliest"]), float(w["latest"]))
        if key not in self.owner:
            raise ValueError(f"window {w.get('n')} is none of the pull's windows")
        self.close()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.part = self.dir / f"r{int(w['n'])}.part"
        self.fh = open(self.part, "w", encoding="utf-8", newline="\n")

    def rows(self, rows):
        for r in rows or ():
            self.fh.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")

    def commit(self, w, records=None):
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        self.fh = None
        pulln = self.owner[(float(w["earliest"]), float(w["latest"]))]
        os.replace(self.part, self.dir / f"r{int(w['n'])}-w{pulln}.jsonl")
        self.part = None

    def abort(self, w=None):
        self.close()
        if self.part is not None:
            try:
                self.part.unlink()
            except FileNotFoundError:
                pass
            self.part = None

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None


def batches(path, size=500):
    """The rows of a replay file, `size` at a time."""
    batch = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                batch.append(json.loads(line))
                if len(batch) >= size:
                    yield batch
                    batch = []
    if batch:
        yield batch


# ---------------------------------------------------------------------------------------------- the job's record
TERMINAL = ("committed", "not updated")


class Record:
    """The top-up job's own record (R3, R5): its transport, and per pull its replay folder, windows, modules,
    whether the export finished and each unit's outcome ("committed" or "not updated: why"). Written whole (a new
    file replaced), so an interruption leaves the last one. `path` None keeps it in memory."""

    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.data = {"transport": {}, "pulls": {}}
        if self.path is not None and self.path.is_file():
            try:
                got = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(got, dict):
                    self.data.update(got)
                    self.data.setdefault("pulls", {})
            except (OSError, ValueError):
                pass

    def save(self):
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def plan(self, pl, wins):
        for run, names in pl.items():
            p = self.data["pulls"].setdefault(run, {"dir": None, "exported": False, "units": {}})
            p.update(names=sorted(names), windows=sorted(wins.get(run, [])))
        self.save()

    def pull(self, run, rdir):
        self.data["pulls"].setdefault(run, {"units": {}})["dir"] = str(rdir)
        self.save()

    def exported(self, run):
        self.data["pulls"].setdefault(run, {"units": {}})["exported"] = True
        self.save()

    def unit(self, run, name, status):
        self.data["pulls"].setdefault(run, {}).setdefault("units", {})[name] = status
        self.save()

    def done(self, run, name):
        return str(self.data["pulls"].get(run, {}).get("units", {}).get(name, "")).startswith(TERMINAL)

    def reconcile(self, ed, pl):
        """Units an interruption left open, of pulls no longer planned, settled from the store: a gap is "not
        updated" with its reason, a failure marker "not updated", anything else committed (a committed unit is never
        called failed)."""
        con = _open(ed)
        try:
            for run, p in self.data["pulls"].items():
                if run in pl:
                    continue
                for name in p.get("names", ()):
                    if self.done(run, name):
                        continue
                    failed, gaps = _state(con, name) if con is not None else (set(), {})
                    p.setdefault("units", {})[name] = (
                        f"not updated: {gaps[run]}" if run in gaps
                        else "not updated: it failed in this pull when it was made" if run in failed else "committed")
        finally:
            if con is not None:
                con.close()
        self.save()

    def sids(self):
        """[sid]: the searches of the record's replays still running on Splunk (their manifests)."""
        out = []
        for p in self.data["pulls"].values():
            m = Path(p["dir"]) / "manifest.json" if p.get("dir") else None
            if m is None or not m.is_file():
                continue
            try:
                for w in json.loads(m.read_text(encoding="utf-8")).get("windows") or []:
                    if w.get("sid") and w.get("state") in ("running", "downloading"):
                        out.append(str(w["sid"]))
            except (OSError, ValueError, AttributeError):
                continue
        return out

    def progress(self):
        """(done, total): windows exported and units read, of the record's plan."""
        done = total = 0
        for p in self.data["pulls"].values():
            wins, names = p.get("windows") or [], p.get("names") or []
            total += len(wins) + len(names)
            if p.get("exported"):
                done += len(wins)
            elif p.get("dir") and Path(p["dir"]).is_dir():
                done += min(len(wins), len(list(Path(p["dir"]).glob("r*-w*.jsonl"))))
            done += sum(1 for n in names if self.done_unit(p, n))
        return done, total

    @staticmethod
    def done_unit(p, name):
        return str((p.get("units") or {}).get(name, "")).startswith(TERMINAL)
