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
checks again; while it holds, nothing is evaluated again.

A version whose new module needs records discarded at ingest also sets "rebuild": True (and names the module in
"module"): rewriting the report cannot bring those records back, only the investigation's rebuild can (owner: "just
rebuild the investigation ... Just for new modules"). Each version's own scope decides whether its rebuild applies
(unknown facts count as affected). A rebuild deletes local results, some maybe past Splunk retention, so it is never
started here. The need is recorded per version (entities/rebuild_check.json) before the report is written again
with what the stored records allow; the case shows it until a rebuild the owner starts (the existing confirmed one)
completes."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from voyager import common, families

MARKER = "report_check.json"
REBUILDS = "rebuild_check.json"
# entities/: the rebuild need was checked at this version against this evidence (no table read until it changes)
REBUILD_MARK = "rebuild_mark.json"
# entities/: cached analyzer compatibility check keyed to store state + selection + parser versions (#216)
COMPAT_MARK = "compat_mark.json"
_FACTS = {"families", "network", "unread", "legacy", "explicit", "account_use", "launch_proof", "scenario_keys", "commands",
          "linked_wording", "selected"}
_KEYS = _FACTS | {"rebuild", "module", "analyzer", "evidence", "stored_inputs", "refresh_analyzers"}


def valid(scope):
    """A scope entry the rule can read: known families, flags and a module name only, and at least one of the
    facts it applies to. Only an explicit display-only change needs no facts. Anything else counts as "all"."""
    if isinstance(scope, dict) and len(scope) == 1 and scope.get("display_only") is True:
        return True
    ra = scope.get("refresh_analyzers", ()) if isinstance(scope, dict) else ()
    return isinstance(scope, dict) and set(scope) <= _KEYS and bool(set(scope) & _FACTS) \
        and isinstance(scope.get("families", set()), (set, frozenset, list, tuple)) \
        and all(isinstance(f, str) and families.get(f) for f in scope.get("families", ())) \
        and isinstance(ra, (set, frozenset, list, tuple)) \
        and all(isinstance(a, str) and a for a in ra) \
        and all(isinstance(scope.get(k, False), bool) for k in ("network", "unread", "legacy", "explicit", "account_use", "launch_proof",
                                                                "scenario_keys", "commands", "linked_wording", "selected",
                                                                "rebuild", "stored_inputs")) \
        and isinstance(scope.get("module", ""), str) and isinstance(scope.get("analyzer", ""), str) \
        and _evidence_ok(scope.get("evidence", {})) \
        and bool(scope.get("families") or scope.get("network") or scope.get("unread") or scope.get("legacy")
                 or scope.get("explicit") or scope.get("launch_proof") or scope.get("account_use")
                 or scope.get("scenario_keys") or scope.get("commands") or scope.get("linked_wording")
                 or scope.get("selected"))


def _evidence_ok(ev):
    """An "evidence" entry: {known family: {event type: a word its record's fields must hold, or ""}}."""
    return isinstance(ev, dict) and all(
        isinstance(f, str) and families.get(f) and isinstance(acts, dict) and acts
        and all(isinstance(a, str) and a and isinstance(w, str) for a, w in acts.items()) for f, acts in ev.items())


def _evidence(d, scope):
    """Whether the case's records positively hold one of the scope's "evidence" actions (the kinds the families
    read: family, event type, and a word their fields hold) or compatible store evidence for a typed analyzer:
    True or False; None when it cannot be known. A scope without "evidence" and without a compatible_in_store
    hook asks for none (True). An external search for a module needs True (#152, #201, #216)."""
    want = scope.get("evidence")
    a = _typed(scope.get("analyzer"))
    has_hook = a is not None and hasattr(a, "compatible_in_store")
    if not want and not has_hook:
        return True
    db = _mapper(d)
    if db is None:
        return None
    if not want and has_hook:
        fp = state(d)
        sel = int(getattr(a, "selection_version", 1))
        cache_path = Path(d) / "entities" / COMPAT_MARK
        try:
            cache = common.read_json(cache_path, {})
        except ValueError:
            cache = {}
        if isinstance(cache, dict):
            hit = cache.get(a.name)
            if isinstance(hit, dict) and hit.get("state") == fp and hit.get("sel") == sel and isinstance(hit.get("ok"), bool):
                return hit["ok"]
        else:
            cache = {}
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            if want:
                for fam, acts in sorted(want.items()):
                    for act, word in sorted(acts.items()):
                        for (fields,) in con.execute("SELECT fields FROM kind_fam WHERE fam = ? AND action = ?",
                                                     (fam, act)):
                            if qualified(word, _fields(fields)):        # the analyzer's own test (A3, #152)
                                return True
                return False
            ok = bool(a.compatible_in_store(con))
        finally:
            con.close()
    except sqlite3.Error:
        return None
    cache[a.name] = {"state": fp, "sel": sel, "ok": ok}
    _write_unfrozen(d, [(cache_path, cache)])
    return ok


def _fields(text):
    try:
        got = json.loads(text or "{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def qualified(word, fields):
    from voyager.analyzers.actions import qualified as q
    return q(word, fields)


def span(stored, current, table):
    """The union of the scopes of every version in (stored, current]; None when any of them is "all", missing or
    unreadable (every investigation, as before)."""
    out = {"families": set(), "network": False, "unread": False, "legacy": False, "explicit": False}
    for v in range(stored + 1, current + 1):
        scope = table.get(v)
        if not valid(scope):
            return None
        if scope.get("stored_inputs") and scope.get("analyzer"):
            out.setdefault("analyzers", set()).add(scope["analyzer"])
        else:
            out["families"] |= set(scope.get("families", ()))
            out["unread"] |= scope.get("unread", False)
        if scope.get("refresh_analyzers"):
            out.setdefault("analyzers", set()).update(scope["refresh_analyzers"])
        out["network"] |= scope.get("network", False)
        out["legacy"] |= scope.get("legacy", False)
        out["explicit"] |= scope.get("explicit", False)
        if scope.get("commands"):
            out["commands"] = True
        if scope.get("launch_proof"):
            out["launch_proof"] = True
        if scope.get("account_use"):
            out["account_use"] = True
        if scope.get("scenario_keys"):
            out["scenario_keys"] = True
        if scope.get("linked_wording"):
            out["linked_wording"] = True
        if scope.get("selected"):
            out["selected"] = True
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
    """A fingerprint of the case's evidence and parser state from file stats only, so checking a mark reads no table
    (the status path checks it on every call): the mapper database and its write-ahead log (any pull, extension or
    re-parse writes them), case.json (its seeds), each network run's stream and manifests, and the family
    versions."""
    ed = Path(d) / "entities"
    parts = [_stat(ed / name) for name in ("mapper.db", "mapper.db-wal", "case.json")]
    for p in _network_runs(d):
        parts.append([p.name] + [_stat(p / f) for f in ("stream.db", "pull/manifest.json", "export/manifest.json")])
    return hashlib.sha256(json.dumps([parts, families.versions()], sort_keys=True).encode()).hexdigest()


def facts(d):
    """{"families", "unread", "network", "legacy"} of the records the case holds; None when they cannot be known.
    "legacy": the case holds an earlier version's pulls, with no window records (their coverage says so by pull)."""
    d = Path(d)
    out = {"families": set(), "unread": False, "network": bool(_network_runs(d)), "legacy": False}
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
            out["families"] = {f for (f,) in con.execute("SELECT DISTINCT fam FROM kind_fam")}
            if not all(isinstance(f, str) and f and families.get(f) for f in out["families"]):
                return None                         # a blank or unknown family: what it read is unknown
            out["unread"] = bool(con.execute(
                "SELECT EXISTS (SELECT 1 FROM kind k WHERE NOT EXISTS (SELECT 1 FROM kind_fam f "
                "WHERE f.run = k.run AND f.tag = k.tag AND f.sig = k.sig))").fetchone()[0])
            legacy = ("SELECT 1 FROM run_parsers r WHERE NOT EXISTS (SELECT 1 FROM window_parsers w WHERE w.run = "
                      "r.run)") if "window_parsers" in have else "SELECT 1 FROM run_parsers"
            out["legacy"] = "run_parsers" in have and bool(con.execute(f"SELECT EXISTS ({legacy})").fetchone()[0])
        finally:
            con.close()
    except sqlite3.Error:
        return None
    return out


def _applies(got, scope):
    return bool(got["families"] & set(scope.get("families", ())) or (got["unread"] and scope.get("unread"))
                or (got["network"] and scope.get("network")) or (got.get("legacy") and scope.get("legacy")))


def _commands(d):
    """Only a local report refresh; never mark an input selection as stale."""
    db = _mapper(d)
    if db is None:
        return False
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='an_obs'").fetchone():
                return False
            return bool(con.execute("""
                SELECT 1 FROM an_obs WHERE analyzer='actions' AND kind='action'
                    AND json_extract(body,'$.action') IN ('1','4688')
                    AND json_extract(body,'$.fields.command_line') IS NOT NULL
                UNION ALL SELECT 1 FROM an_obs WHERE analyzer='linux' AND (kind='exec_cmd' OR
                    (kind='audit_group' AND json_extract(body,'$.action') IN ('execve','execveat')
                    AND json_extract(body,'$.outcome')='success')) LIMIT 1""").fetchone())
        finally:
            con.close()
    except sqlite3.Error:
        return None


def _explicit(d, *, launch_proof=False, account_use=False):
    """Whether the case retains an explicit-credential (4648) record naming its target in its authentication samples
    (auth_sample: kept before any family reads it, so a record no family tagged as Windows) while a committed window
    lacks the actions module's current measurement: the Kerberos command coverage of such a case reads differently
    (R8, #160). Read only when such a window exists; True, False, or None when it cannot be known (which refreshes
    the report locally and authorizes nothing else)."""
    db = _mapper(d)
    if db is None:
        return False
    try:
        from voyager.analyzers.actions import ANALYZER
        from voyager.analyzers.incident import kerberos
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if account_use:
                if "kind_fam" in have and con.execute(
                        "SELECT 1 FROM kind_fam WHERE fam='windows' AND action='4648' LIMIT 1").fetchone():
                    return True
                if "auth_sample" not in have:
                    return False
                for (raw,) in con.execute("SELECT raw FROM auth_sample"):
                    view = kerberos._record_view(raw)
                    if "4648" in view and kerberos.extract_fields(view)["event_id"] == "4648":
                        return True
                return False
            if launch_proof:
                from voyager.topup import retained_target
                return retained_target(con)
            if "auth_sample" not in have or "window_parsers" not in have:
                return False
            measured = (f"EXISTS (SELECT 1 FROM an_win a WHERE a.analyzer = 'actions' AND a.run = w.run AND a.n = w.n "
                        f"AND a.ver >= {int(ANALYZER.selection_version)})") if "an_win" in have else "0"
            if not con.execute(f"SELECT EXISTS (SELECT 1 FROM window_parsers w WHERE NOT {measured})").fetchone()[0]:
                return False
            return any(kerberos.explicit_target(raw) for (raw,) in con.execute("SELECT raw FROM auth_sample"))
        finally:
            con.close()
    except Exception:           # unknown: refreshed locally, never more
        return None


def _scenario_keys(d):
    """Whether the case's last report could tell its linked groups otherwise now that a searched password is a key
    entity of the chain holding it (and a change of its events holds its credential rows) and a group no key
    entity takes part in ranks after one it does: it has a password seed and linked groups or a change episode, or
    more than one linked group with one naming no key entity. Read from the saved
    model (the workspace snapshot), never analysing again: True, False, or None when it cannot be read."""
    ed = Path(d) / "entities"
    if _mapper(d) is None:
        return False
    try:
        from voyager import cred_seeds
        from voyager.analyzers.incident.workspace import store
        snap = store.read(ed, timeout=1.0)
        if snap is None:
            return None
        groups, change = {}, False
        for e in snap.get("episodes") or ():
            change |= e.get("kind") == "change"
            if e.get("group") is not None:
                groups.setdefault(e["group"], []).append(bool(e.get("key_entities")))
        if (groups or change) and cred_seeds.credential_values(ed):
            return True
        return len(groups) > 1 and not all(any(g) for g in groups.values())
    except Exception:           # unknown: refreshed locally, never more
        return None


def _linked_wording(d):
    """Whether the case's last report tells its linked groups in other words now that a change is told without its
    source, the same step in sequence once with its count, and a recurring rhythm once with its occurrences: a linked
    group holds a change, or the primary group (group 0) repeats the same step (kind, what, detections) within an
    overlapping window run or in adjacent time-ordered runs. Read from the saved model (the workspace snapshot),
    never analysing again: True, False, or None when it cannot be read."""
    if _mapper(d) is None:
        return False
    try:
        from voyager.analyzers.incident import episodes
        from voyager.analyzers.incident.workspace import store
        snap = store.read(Path(d) / "entities", timeout=1.0)
        if snap is None:
            return None
        primary = []
        for e in snap.get("episodes") or ():
            grp = e.get("group")
            if grp is None:
                continue
            if e.get("kind") == "change":
                return True
            if grp == 0:
                primary.append(e)
        if not primary:
            return False

        def step(e):
            return (e.get("kind"), e.get("what"), tuple(e.get("detections") or ()))

        prev = None
        for run in episodes.in_time_order(primary):
            steps = [step(e) for e in run]
            if len(steps) != len(set(steps)):
                return True
            sig = tuple(steps)
            if prev is not None and sig == prev:
                return True
            prev = sig
        return False
    except Exception:           # unknown: refreshed locally, never more
        return None


def _typed(name):
    """The installed typed analyzer a version's module is (it records the windows it measured, an_win), or None."""
    if not name:
        return None
    from voyager import analyzers
    a = analyzers.installed().get(name)
    return a if a is not None and not getattr(a, "broken", False) and getattr(a, "consumes", None) else None


def _unmeasured(d, a):
    """Whether the case holds committed windows `a` did not measure under its current selection; None when its
    coverage says nothing."""
    cov = a.coverage(Path(d) / "entities")
    if cov is None:         # a hidden module (its analyses tell what it keeps): its windows' own selection record
        from voyager.analyzers.base import Analyzer
        cov = Analyzer.coverage(a, Path(d) / "entities")
    return None if cov is None else cov.get("skipped", 0) > 0


def rebuild_due(d, stored, current, table):
    """The latest version up to `current` whose own scope asks for a rebuild and applies to the records this case
    holds (unknown facts count as affected); None otherwise. A version whose module is an installed typed analyzer
    asks for it while the store holds windows that analyzer never measured (or measured under an older selection),
    whatever the store's stamp; any other version while it is after `stored`, the version that mapped the store's
    oldest records. Never raises."""
    try:
        return _due(d, stored, current, table)
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return None


def _due(d, stored, current, table):
    """rebuild_due, raising when what it reads cannot be read: a failed read is no answer."""
    due = _due_all(d, stored, current, table)
    return due[0] if due else None


def _due_all(d, stored, current, table):
    """Every version _due would name, newest first: a newer one never hides an older one's own need (#152)."""
    if not isinstance(stored, int) or not isinstance(current, int):
        return []
    wanted = sorted((v for v, s in table.items() if isinstance(v, int) and v <= current and valid(s)
                     and s.get("rebuild")), reverse=True)
    got, out = None, []
    for v in wanted:
        a = _typed(table[v].get("analyzer"))
        need = _unmeasured(d, a) if a is not None else None
        if not (need if need is not None else v > stored):
            continue
        got = facts(d) if got is None else got
        if "evidence" in table[v] or (a is not None and hasattr(a, "compatible_in_store")):
            # a module's own input: only on positive evidence, never unknown facts
            if got is not None and _applies(got, table[v]) and _evidence(d, table[v]) is True:
                out.append(v)
        elif got is None or _applies(got, table[v]):
            out.append(v)
    return out


def module(table, version):
    return (table.get(version) or {}).get("module") or f"report version {version}"


def rebuilds(d):
    """{version: {"version", "job", "state"}} of the rebuilds started for this case's bumps."""
    try:
        got = common.read_json(Path(d) / "entities" / REBUILDS, {})
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def record_rebuild(d, version, job, state="queued"):
    rec = rebuilds(d)
    rec[str(version)] = {"version": version, "job": job, "state": state}
    save_rebuilds(d, rec)


def _frozen(d):
    """An archived case (or one whose flag cannot be read) keeps its records and marks as they were archived."""
    from voyager import archive
    return archive.frozen(d) is not None


def _write_unfrozen(d, writes):
    """Write [(path, obj), ...] in order under the flag's lock, only while the case is not archived (A1): an archive
    lands before (nothing is written) or after all of them. True when written."""
    from voyager import archive
    with archive.held(d) as rec:
        if rec is not None:
            return False
        for path, obj in writes:
            common.write_json_atomic(path, obj)
        return True


def save_rebuilds(d, rec):
    _write_unfrozen(d, [(Path(d) / "entities" / REBUILDS, rec)])


# A store mapped before it recorded the version that mapped it was mapped by version 90's code or earlier
UNSTAMPED = 90


def mapped_by(d):
    """The report version whose code mapped this case's oldest records (the store records it), UNSTAMPED for a
    store from before that record or one that cannot be read; None when nothing is mapped."""
    db = Path(d) / "entities" / "mapper.db"
    if not db.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            row = con.execute("SELECT value FROM mapper_meta WHERE key = 'mapped_by_report'").fetchone()
        finally:
            con.close()
        return int(row[0]) if row else UNSTAMPED
    except (sqlite3.Error, ValueError, TypeError):
        return UNSTAMPED


def flag_rebuild(d, current, table):
    """Record that this case needs the rebuild of the latest version after the one that mapped its records whose
    module needs one, once (state "needed"). Decided from the store, never from the report file, which may be
    missing, cut short or already rewritten (#111). Nothing on an archived case. Never raises."""
    try:
        if _frozen(d):
            return
        scopes = [s for v, s in table.items() if isinstance(v, int) and v <= current and valid(s) and s.get("rebuild")]
        if not scopes:
            return
        # checked once per evidence: an unchanged case is not read again on each open (A3)
        key = {"checked": current, "state": state(d),
               "analyzers": {n: getattr(_typed(n), "selection_version", None)
                             for n in sorted({s["analyzer"] for s in scopes if s.get("analyzer")})}}
        mark_path = Path(d) / "entities" / REBUILD_MARK
        try:
            if common.read_json(mark_path, None) == key:
                return
        except ValueError:
            pass                                    # a damaged mark is no mark
        stored = mapped_by(d)
        if stored is None:
            return
        due = _due_all(d, stored, current, table)    # a read that fails is not recorded as checked (A2): the
        writes = []                                     # next ordinary pass reads it again
        rec = rebuilds(d)
        new = [v for v in due if str(v) not in rec and not table[v].get("analyzer")]   # typed: the top-up's
        for v in new:                                   # every due version gets its own record (#152)
            rec[str(v)] = {"version": v, "job": None, "state": "needed"}
        if new:
            writes.append((Path(d) / "entities" / REBUILDS, rec))
        # the scans ran outside the flag's lock; the need, then its mark, are written together under it, or neither
        # (an archive meanwhile): a mark is never left for a need that was skipped (#111)
        _write_unfrozen(d, writes + [(mark_path, key)])
    except (OSError, ValueError, TypeError, sqlite3.Error):
        pass


def marked(d, stored, current, table):
    """True when a valid mark already says the report written at `stored` stays current at `current`: file stats
    only, no table read, nothing written. The status path uses this alone; only skips() evaluates."""
    try:
        if not isinstance(stored, int) or stored >= current:
            return False
        scope = span(stored, current, table)
        if scope is None:
            return False
        if not any(scope.values()):  # display-only: no evidence check or mark needed
            return True
        fp = state(d)
        try:
            mark = common.read_json(Path(d) / "entities" / MARKER, None)
        except ValueError:
            return False
        return fp is not None and mark == {"checked": current, "from": stored, "state": fp}
    except (OSError, ValueError, TypeError):
        return False


def _has_analyzer_inputs(d, names):
    """Whether mapper.db holds any retained observations (an_obs) for the named typed analyzers (#201).
    False when the table or rows are absent so reports without inputs do not regenerate for nothing."""
    if not names:
        return False
    db = _mapper(d)
    if db is None:
        return False
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='an_obs'").fetchone():
                return False
            qs = ",".join("?" for _ in names)
            row = con.execute(f"SELECT EXISTS (SELECT 1 FROM an_obs WHERE analyzer IN ({qs}))", tuple(sorted(names))).fetchone()
            return bool(row and row[0])
        finally:
            con.close()
    except sqlite3.Error:
        return None


def _selected(d):
    """Whether the case holds a value its user selected (None: not readable)."""
    from voyager.analyzers.incident import relevance
    try:
        return bool(relevance.selected(Path(d) / "entities"))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def skips(d, stored, current, table):
    """True when the report written at version `stored` stays current at `current`: no bump in between applies to
    the records this case holds. Records the check (or trusts the mark of an unchanged case). Never raises: an
    error means False, which regenerates as before."""
    try:
        if not isinstance(stored, int) or stored >= current:
            return False
        scope = span(stored, current, table)
        if scope is None:
            return False
        if not any(scope.values()):
            return True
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
                or (got["network"] and scope["network"]) or (got.get("legacy") and scope.get("legacy")):
            return False
        if scope.get("commands") and _commands(d) is not False:
            return False
        if scope.get("launch_proof") and _explicit(d, launch_proof=True) is not False:
            return False
        if scope.get("account_use") and _explicit(d, account_use=True) is not False:
            return False
        if scope.get("explicit") and _explicit(d) is not False:
            return False
        if scope.get("scenario_keys") and _scenario_keys(d) is not False:
            return False
        if scope.get("linked_wording") and _linked_wording(d) is not False:
            return False
        if scope.get("selected") and _selected(d) is not False:
            return False
        if scope.get("analyzers") and _has_analyzer_inputs(d, scope["analyzers"]) is not False:
            return False
        # an archived case is read as usual, never marked
        _write_unfrozen(d, [(mark_path, {"checked": current, "from": stored, "state": fp})])
        return True
    except (OSError, ValueError, TypeError):
        return False
