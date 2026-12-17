"""Which investigations a report-format bump applies to (owner: "only the investigations that have findings
compatible with the new parser/analyzer should be regenerated").

Each bump declares its scope in incident.REPORT_SCOPE. A case is in scope when it holds SOURCE RECORDS the change
reads, never judged by its earlier findings (the new logic may find what the old one missed). The facts come from
what is on disk, cheaply, without reading an event, running a parser or querying Splunk:
  - the families the mapper read each kind of record as (entities/mapper.db kind_fam);
  - whether it holds records no family read (a kind with no kind_fam row);
  - whether it holds network runs (network/<run>), which the network analysis reads without the families.
Facts that cannot be read (no kind_fam table, an unreadable mapper.db, mapped seeds without one) regenerate the
case, as every bump did before.

A case out of scope keeps its report and gets a mark (entities/report_check.json): the version it was checked
against, the version its report was written at, and a fingerprint of its evidence and parser state. The mark
lapses when any of them changes (a new pull or extension, a re-parse, a family version), so the next start or open
checks again; while it holds, nothing is evaluated again."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from voyager import common, families

MARKER = "report_check.json"
_KEYS = {"families", "network", "unread"}


def valid(scope):
    """A scope entry the rule can read: known families, and flags only. Anything else counts as "all"."""
    return isinstance(scope, dict) and set(scope) <= _KEYS and bool(set(scope) & _KEYS) \
        and isinstance(scope.get("families", set()), (set, frozenset, list, tuple)) \
        and all(isinstance(f, str) and families.get(f) for f in scope.get("families", ())) \
        and all(isinstance(scope.get(k, False), bool) for k in ("network", "unread"))


def span(stored, current, table):
    """The union of the scopes of every version in (stored, current]; None when any of them is "all", missing or
    unreadable (every investigation, as before)."""
    out = {"families": set(), "network": False, "unread": False}
    for v in range(stored + 1, current + 1):
        scope = table.get(v)
        if not valid(scope):
            return None
        out["families"] |= set(scope.get("families", ()))
        out["network"] |= scope.get("network", False)
        out["unread"] |= scope.get("unread", False)
    return out


def _stat(p):
    try:
        st = os.stat(p)
    except OSError:
        return None
    return [st.st_size, st.st_mtime_ns]


def _network_runs(d):
    nd = Path(d) / "network"
    return sorted(p for p in nd.iterdir() if p.is_dir()) if nd.is_dir() else []


def _mapper(d):
    db = Path(d) / "entities" / "mapper.db"
    return db if db.is_file() else None


def state(d):
    """A fingerprint of the case's evidence and parser state, from row counts and file stats only; None when it
    cannot be read."""
    parts = []
    db = _mapper(d)
    if db is not None:
        try:
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
            try:
                have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                for table, what in (("kind", "count(*), coalesce(sum(n), 0)"),
                                    ("kind_fam", "count(*)"),
                                    ("run_parsers", "count(*), max(recorded_at)"),
                                    ("window_parsers", "count(*), max(recorded_at)")):
                    parts.append(list(con.execute(f"SELECT {what} FROM {table}").fetchone()) if table in have else None)
            finally:
                con.close()
        except sqlite3.Error:
            return None
    for p in _network_runs(d):
        parts.append([p.name] + [_stat(p / f) for f in ("stream.db", "pull/manifest.json", "export/manifest.json")])
    return hashlib.sha256(json.dumps([parts, families.versions()], sort_keys=True).encode()).hexdigest()


def facts(d):
    """{"families", "unread", "network"} of the records the case holds; None when they cannot be known."""
    d = Path(d)
    out = {"families": set(), "unread": False, "network": bool(_network_runs(d))}
    db = _mapper(d)
    if db is None:
        seeds = (common.read_json(d / "entities" / "case.json", {}) or {}).get("seeds")
        return None if seeds else out             # mapped seeds whose database is gone: unknown
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "kind" not in have or "kind_fam" not in have:
                return None                         # mapped before the families were recorded per kind
            out["families"] = {f for (f,) in con.execute("SELECT DISTINCT fam FROM kind_fam") if f}
            out["unread"] = bool(con.execute(
                "SELECT EXISTS (SELECT 1 FROM kind k WHERE NOT EXISTS (SELECT 1 FROM kind_fam f "
                "WHERE f.run = k.run AND f.tag = k.tag AND f.sig = k.sig))").fetchone()[0])
        finally:
            con.close()
    except sqlite3.Error:
        return None
    return out


def skips(d, stored, current, table):
    """True when the report written at version `stored` stays current at `current`: no bump in between applies to
    the records this case holds. Records the check (or trusts the mark of an unchanged case). Never raises: an
    error means False, which regenerates as before."""
    try:
        if stored is None or not isinstance(stored, int) or stored >= current:
            return False
        scope = span(stored, current, table)
        if scope is None:
            return False
        fp = state(d)
        if fp is None:
            return False
        mark_path = Path(d) / "entities" / MARKER
        try:
            mark = common.read_json(mark_path, None)
        except ValueError:
            mark = None                             # a damaged mark is no mark: checked again
        if mark == {"checked": current, "from": stored, "state": fp}:
            return True
        got = facts(d)
        if got is None:
            return False
        if got["families"] & scope["families"] or (got["unread"] and scope["unread"]) \
                or (got["network"] and scope["network"]):
            return False
        common.write_json_atomic(mark_path, {"checked": current, "from": stored, "state": fp})
        return True
    except (OSError, ValueError, TypeError):
        return False
