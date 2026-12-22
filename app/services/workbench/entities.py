"""Entity mapper searches: map values, analyzers, remove values, recreate, extend; report jobs."""
import logging
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

from .core import PY, _case_writer, _entity_progress, _read, _report_step, _with_creds, _write
from . import hold, core as _core, jobs as _jobs, summaries as _summaries

logger = logging.getLogger(__name__)


@_case_writer
def start_entities(slug, values, earliest=None, latest=None, include="", max_events=500000, title="",
                   reset_range=False, include_incomplete=False, extra_meta=None):
    d = _core.inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    values = [v.strip() for v in (values or ()) if v and v.strip()]
    ed = d / "entities"
    ed.mkdir(parents=True, exist_ok=True)
    if not values and reset_range:
        values = [s["value"].strip() for s in _read(ed / "case.json", {"seeds": []}).get("seeds", [])
                  if isinstance(s, dict) and (s.get("value") or "").strip()]
    inc = _summaries._incomplete_seeds(ed) if (include_incomplete or not values) else []
    if not values and not inc:
        raise ValueError("no values to map")
    if not values and inc:
        include_incomplete = True
    earliest, latest = earliest or inv["earliest"], latest or inv.get("latest") or "now"
    from voyager import cred_seeds
    if values:
        cred_seeds.undismiss(ed, values)
    common = _core._common_export_args(d)
    # all the values in one search (and one raw pull per index/sourcetype), each event tagged in Splunk with
    # the values it matches and stored once (with URL-encoding variants via pivot_graph.variants)
    argv = [PY, "-m", "voyager.pivot_graph", "seeds", str(ed), f"--earliest={earliest}", f"--latest={latest}",
            "--max-events", str(int(max_events))] + common
    if include.strip():
        argv += [f"--include={include.strip()}"]
    if reset_range:
        argv.append("--reset-range")   # a value already mapped with another range is searched again
    if include_incomplete:
        argv.append("--incomplete")
        if (extra_meta or {}).get("resume_incomplete"):
            argv.append("--automatic-resume")
    # values come from the logs: after "--" a value such as "--base-search=... | delete" stays a value
    if values:
        argv += ["--", *values]
    if values:
        name = f"Search {values[0][:60]}" if len(values) == 1 else f"Search {len(values)} values together"
    else:
        name = f"Search {len(inc)} incomplete value(s) together"
    steps = _with_creds(d, [{"name": name, "argv": argv,
                             "progress": _entity_progress(ed)},
                            _report_step(d)])
    if not title.strip():
        title = ("Map " + ", ".join(values))[:100] if values else f"Search {len(inc)} incomplete value(s)"
    else:
        title = title.strip()
    meta = {"values": values, "earliest": earliest, "latest": latest}
    if extra_meta:
        meta.update(extra_meta)
    jid = _jobs._new_job(d, "entities", title, steps, lock="entities", meta=meta)
    _jobs._spawn(d / "jobs" / jid)
    return jid


def _analyzer_list(ed):
    """The installed analyzers (P3) for the entity mapper: broken ones with their error, each output with its link
    when present. One that collects for another analyzer's report (listed False, J1) has no button; it is in the
    list only when an earlier run left its files, so they stay linked."""
    from voyager import analyzers as an
    out = []
    for name, a in sorted(an.installed().items()):
        automatic = bool(getattr(a, "automatic", False))         # K1: no button, its files linked
        listed = getattr(a, "listed", True) and not automatic
        if not listed and not automatic and not any(_output(ed, f).is_file() for f in a.outputs):
            continue
        out.append({"name": name, "title": a.title or name, "description": getattr(a, "description", "") or "",
                    "listed": listed, "automatic": automatic,
                    "broken": bool(a.broken), "error": a.error if a.broken else "",
                    "outputs": [{"file": f, "label": (getattr(a, "labels", None) or {}).get(f) or f"{a.title or name}: {f}",
                                 "href": _output(ed, f).is_file() and f"entities/{f}"} for f in a.outputs]})
    return out


def _output(ed, f):
    """An analyzer's output file; the report's own are read from its published generation (#109)."""
    from voyager import published
    return published.path(ed, f) if f in published.NAMES else Path(ed) / f


def analyzers(slug):
    return _analyzer_list(_core.inv_dir(slug) / "entities")


def start_analyzer(slug, name):
    """Run one installed analyzer over the entity mapper's store (voyager.analyzers.run)."""
    from voyager import analyzers as an
    a = an.installed().get(name)
    if a is None:
        raise ValueError(f"no analyzer named {name!r}")
    if a.broken:
        raise ValueError(f"the analyzer {name!r} cannot run: {a.error}")
    d = _core.inv_dir(slug)
    ed = d / "entities"
    if not (ed / "seeds").is_dir() and not (ed / "groups").is_dir():
        raise ValueError("no entity searches yet")
    title = _read(d / "investigation.json", {}).get("name", "") or slug
    step = {"name": a.title, "argv": [PY, "-m", "voyager.analyzers.run", name, str(d), "--title", f"{title}: {a.title}"]}
    jid = _jobs._new_job(d, "entities", a.title, [step], lock="entities")
    _jobs._spawn(d / "jobs" / jid)
    return jid


def start_auth(slug):
    """Authentication analysis of the entity mapper's dump (failed / locked / successful logons)."""
    return start_analyzer(slug, "auth")


LEGACY_ENTITY_OUTPUTS = ("graph.html", "graph_entities.xlsx", "auth_report.html", "auth_events.xlsx",
                         "auth_events.jsonl", "graph_entities.csv", "auth_events.csv")   # the last three: older investigations (U1)


def entity_outputs():
    """Every file the entity mapper and the installed analyzers write in the entities folder."""
    from voyager import analyzers as an
    return LEGACY_ENTITY_OUTPUTS + tuple(f for a in an.installed().values() for f in a.outputs
                                         if f not in LEGACY_ENTITY_OUTPUTS and Path(f).name == f and f not in (".", ".."))


def _group_has_data(ed, gid):
    """True when group gid already holds pulled part-*.jsonl files or completed Stage-1 windows on disk."""
    g = Path(ed) / "groups" / gid
    if not g.is_dir():
        return False
    if any(g.rglob("part-*.jsonl")):
        return True
    m = _read(g / "stage1" / "manifest.json", {}) or {}
    return any(w.get("state") == "done" for w in (m.get("windows") or []))


def _entities_plan(d, values=None):
    """What removing mapped values takes away: (values removed, folders removed, folders kept because values that
    stay share them, everything when values is None)."""
    ed = d / "entities"
    case = _read(ed / "case.json", {"seeds": []})
    seeds = case.get("seeds", [])
    if values is not None:
        from voyager import cred_seeds                 # the page sends a value's id: HTML changes some characters
        values = set(values) | {s["value"] for s in seeds if cred_seeds.tag(s["value"]) in values}
    gone = [s for s in seeds if values is None or s["value"] in values]
    stay = [s for s in seeds if s not in gone]
    from voyager import pivot_graph as pg
    dirs, kept, detach_groups = [], [], set()
    for s in gone:
        if not s.get("group") and s.get("slug"):
            p = ed / "seeds" / s.get("slug", "-")
            if p not in dirs:
                dirs.append(p)
        for gid in pg.seed_all_groups(s):
            g = ed / "groups" / gid
            peers = [o for o in stay if gid in pg.seed_all_groups(o)]
            if peers and (any(o.get("done") for o in peers) or _group_has_data(ed, gid)):
                if g not in kept:
                    kept.append(g)
            else:
                if peers:
                    detach_groups.add(gid)
                if g not in dirs:
                    dirs.append(g)
    return case, gone, stay, dirs, kept, detach_groups


@_case_writer
def delete_entities(slug, values=None, include_creds=True, blacklist=None):
    """Remove mapped values with their search results (all of them when values is None). The graph and the auth
    report are removed too (they describe the values that were there); the graph is rebuilt when values remain.
    blacklist=True blacklists every removed value so auto-collection never re-adds it; blacklist=False clears
    without blacklisting (and skips immediate auto-collection on this delete rebuild); blacklist=None keeps the
    default behavior (dismissing auto-collected credential/expanded seeds)."""
    d = _core.inv_dir(slug)
    if _jobs._entities_busy(d):
        raise RuntimeError("An entity job is running: stop it first.")
    ed = d / "entities"
    from voyager import cred_seeds
    case, gone, stay, dirs, _, detach_groups = _entities_plan(d, None if values is None else set(values))
    if blacklist is not False:
        cred_seeds.dismiss(ed, [name for s in gone if s.get("kind") == "explicit_account"
                                for name in cred_seeds.account_names(s["value"])])
    if blacklist is True:
        cred_seeds.dismiss(ed, [s["value"] for s in gone])
    elif blacklist is False:
        cred_seeds.undismiss(ed, [s["value"] for s in gone])
        include_creds = False
    else:
        cred_seeds.dismiss(ed, [s["value"] for s in gone if s.get("kind") in ("credential", "explicit_account") or s.get("expanded")])
    # (a password or an entity the report expanded to, Z3: not searched again unless cleared without blacklisting)
    if values is None:
        shutil.rmtree(ed, ignore_errors=True)
        return _report_after_removal(d, include_creds=include_creds)
    from voyager import mapper_store, pivot_graph as pg
    for p in dirs:
        shutil.rmtree(p, ignore_errors=True)
        mapper_store.drop(ed, p.relative_to(ed).as_posix())     # what their pulls kept (Stage 4.3)
    for o in stay:
        if o.get("group") in detach_groups:
            o.pop("group", None)
            o.pop("gi", None)
        if o.get("extra_groups"):
            kept_eg = [eg for eg in o["extra_groups"]
                       if not (isinstance(eg, dict) and eg.get("group") in detach_groups)]
            if kept_eg:
                o["extra_groups"] = kept_eg
            else:
                o.pop("extra_groups", None)
    case["seeds"] = stay
    used = {gid for s in stay for gid in pg.seed_all_groups(s)}
    drop_vals = {s["value"] for s in gone}
    cleaned_groups = {}
    for g, v in (case.get("groups") or {}).items():
        if g not in used:
            continue
        gv = dict(v) if isinstance(v, dict) else v
        if isinstance(gv, dict) and isinstance(gv.get("values"), list):
            gv["values"] = [x for x in gv["values"] if x not in drop_vals]
        cleaned_groups[g] = gv
    case["groups"] = cleaned_groups
    _write(ed / "case.json", case)
    for f in entity_outputs():
        try:
            _output(ed, f).unlink(missing_ok=True)
        except OSError as e:                    # open in another program: the next report replaces it
            logger.warning("%s stays until the next report: %s", f, type(e).__name__)
    from voyager.analyzers import incident
    return _report_after_removal(d, meta={"report": incident.REPORT_VERSION}, include_creds=include_creds)


def _report_after_removal(d, **kw):
    """The report without what was removed: now, or on resume while the owner paused the automatic work (they may
    have more to remove, and a report job would be in the way)."""
    if hold.held(d) is None or not _has_report_input(d):
        return _report_job(d, **kw)
    hold.report_later(d)
    return None


def _report_job(d, meta=None, include_creds=True):
    """K1: the report written again on its own, when nothing else is rebuilt; only when there is something left to
    tell (mapped values or a network run)."""
    if not _has_report_input(d):
        _drop_report(d)                     # nothing left to tell: no report of what is gone
        return None
    steps = _with_creds(d, [_report_step(d)]) if include_creds else [_report_step(d)]
    jid = _jobs._new_job(d, "entities", "Incident report", steps, lock="entities", meta=meta)
    _jobs._spawn(d / "jobs" / jid)
    return jid


def _has_report_input(d):
    return bool(_read(d / "entities" / "case.json", {}).get("seeds")) or \
        any(p.is_dir() for p in (d / "network").glob("*"))


def _drop_report(d):
    from voyager import analyzers as an, published
    inc = an.installed().get("incident")
    for f in (inc.outputs if inc else ()):
        if Path(f).name == f:
            (d / "entities" / f).unlink(missing_ok=True)
    published.drop(d / "entities")          # the published set, every generation of it
    from voyager.analyzers.incident import workspace
    workspace.clear(d / "entities")         # and no workspace of it


def _whole_searches(ed, values):
    """The searches holding `values`, each once: all its values and its range. What is offered for discarding is
    the whole search, never a value alone."""
    from voyager import pivot_graph as pg
    case = _read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []}
    case = {**case, "seeds": [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]}
    out, seen = [], set()
    for v in values:
        sd = next((s for s in case["seeds"] if s["value"] == v), None)
        if sd is None or v in seen:
            continue
        team = pg.search_team(case, sd)
        seen.update(s["value"] for s in team)
        out.append({"values": [s["value"] for s in team], "range": pg.search_bounds(ed, case, sd)})
    return out


def recreate_info(ed, case=None):
    """What the page shows for "discard and search again": for each value, the other values its search holds and
    the range it covers (None when not recorded); a discard or search that did not finish; the values left as
    they were, with why."""
    from voyager import pivot_graph as pg
    case = case if case is not None else (_read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []})
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    case = {**case, "seeds": seeds}
    mark = case.get("recreate") or None
    return {"searches": {s["value"]: {"with": pg.search_peers(case, s), "range": pg.search_bounds(ed, case, s)}
                         for s in seeds},
            "pending": mark and {"values": mark.get("values", []), "phase": mark.get("phase")},
            "skipped": case.get("recreate_skipped") or {}}


def extend_info(ed, case=None):
    """What the page shows for "extend backwards": read directly from case.json on disk (survives app restart).
    Lists any unfinished backfill slices (group, values, earliest, latest) and any values refused/skipped."""
    from voyager import pivot_graph as pg
    case = case if case is not None else (_read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []})
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    sub = {**case, "seeds": seeds}
    pending, seen_g = [], set()
    for s in seeds:
        for eg in pg.seed_pending_backfills(s):
            gid = eg["group"]
            if gid in seen_g:
                continue
            seen_g.add(gid)
            team = pg.search_team(sub, s)
            pending.append({
                "group": gid,
                "values": [m["value"] for m in team],
                "earliest": int(eg["earliest"]),
                "latest": int(eg["latest"]),
                "direction": "later" if pg.is_later(eg) else "earlier",
            })
    return {
        "pending": pending or None,
        "skipped": case.get("extend_skipped") or {},
    }


def start_selective_parser_refresh(slug, values):
    """The selected values only: their searches are discarded and run again as they were made."""
    return start_recreate(slug, values)


def start_recreate(slug, values):
    """Discard the selected values' searches and run them again with the definition each was made with (its own
    bounds, filters and limits, never the investigation's defaults); the values searched with them that are not
    selected keep their results. The owner's explicit selection only."""
    from voyager import storage_compact
    vals = list(dict.fromkeys(str(v).strip() for v in (values or ()) if str(v).strip()))
    d = _core.inv_dir(slug)
    ed = d / "entities"
    if not vals and not (_read(ed / "case.json", {}) or {}).get("recreate"):
        raise ValueError("Select at least one value to search again.")
    if _jobs._inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until the running jobs finish before searching again.")
    pending, reason = storage_compact._recovery_status(ed)
    if pending:
        raise RuntimeError(f"Searching again is blocked: {reason}")
    argv = [PY, "-m", "voyager.pivot_graph", "recreate", str(ed), *_core._common_export_args(d)] + (["--", *vals] if vals else [])
    steps = [{"name": f"Search {len(vals)} value(s) again",
              "argv": argv,
              "progress": _entity_progress(ed)},
             _report_step(d)]
    title = f"Discard and search again ({len(vals)} value(s))" if vals else "Finish discarding and searching again"
    jid = _jobs._new_job(d, "entities", title, steps, lock="entities",
                   meta={"values": vals, "recreate": True})
    _jobs._spawn(d / "jobs" / jid)
    return jid


def extend_entities(slug, earliest=None, values=None, update_meta=False, to_now=False):
    """Extend existing entity searches backwards to an earlier start time (or resume unfinished extensions when
    `earliest` is omitted), pulling ONLY the missing earlier interval while keeping existing results, the original
    end bound, original filters/options, and original search membership. `to_now`: the owner's manual "Extend to
    now": one end time is read here, once, and every search pulls only [its own verified end, that time); refused
    while any extension is unfinished (Finish, without `earliest`, resumes that one with its recorded bounds)."""
    from voyager import pivot_graph as pg, storage_compact
    d = _core.inv_dir(slug)
    ed = d / "entities"
    case = _read(ed / "case.json", {}) or {}
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    if not seeds:
        raise ValueError("No mapped values in this investigation yet.")
    if case.get("recreate"):
        raise RuntimeError("Finish the pending discard-and-search-again run before extending searches backwards.")
    if _jobs._inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until the running jobs finish before extending searches backwards.")
    pending, reason = storage_compact._recovery_status(ed)
    if pending:
        raise RuntimeError(f"Extending searches is blocked: {reason}")
    vals = list(dict.fromkeys(str(v).strip() for v in (values or ()) if str(v).strip()))
    want_spec = str(earliest).strip() if earliest is not None else ""
    sub = {**case, "seeds": seeds}
    target_seeds = [s for s in seeds if not vals or s["value"] in set(vals)]
    pend_slices = [eg for s in target_seeds for eg in pg.seed_pending_backfills(s)]
    if to_now and want_spec:
        raise ValueError("Extend either to an earlier start or to now, not both at once.")
    if to_now and pend_slices:      # a new action never quietly runs another unfinished one: Finish does that
        if any(not pg.is_later(eg) for eg in pend_slices):
            raise RuntimeError("An earlier backfill of these searches is unfinished; use Finish the earlier "
                               "backfill before extending to now.")
        raise RuntimeError("An extension of these searches to a later end is unfinished; use Finish to complete "
                           "it (with the end it recorded) before extending to now again.")
    want_hi = int(time.time()) if to_now else None
    if not want_spec and not pend_slices and want_hi is None:
        raise ValueError("Provide an earlier start time to extend backwards.")
    want_lo = None
    if want_spec:
        try:
            want_lo = pg._parse_epoch(want_spec)
        except SystemExit as e:
            raise ValueError(str(e)) from e
        # Refuse a new different earlier extension while a backfill is pending for any targeted team
        conflict = next((eg for eg in pend_slices if int(eg["earliest"]) != want_lo), None)
        if conflict is not None:
            raise RuntimeError(
                f"An earlier backfill ({conflict['earliest']} → {conflict['latest']}) is still unfinished; "
                f"finish it before extending further."
            )
    argv = [PY, "-m", "voyager.pivot_graph", "extend", str(ed)]
    if want_spec:
        argv += ["--earliest", want_spec]
    if want_hi is not None:
        argv += ["--latest", str(want_hi)]
    if update_meta and not vals and want_hi is None:
        argv.append("--update-inv-earliest")
    argv += [*_core._common_export_args(d)]
    if vals:
        argv += ["--", *vals]
    to_iso = (datetime.fromtimestamp(want_hi, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
              if want_hi is not None else "")
    title = (f"Extend {len(vals)} search value(s) backwards to {want_spec}" if vals and want_spec
             else f"Extend searches backwards to {want_spec}" if want_spec
             else f"Extend {len(vals)} search value(s) to {to_iso}" if vals and want_hi is not None
             else f"Extend searches to {to_iso}" if want_hi is not None
             else "Finish extending searches")
    steps = [{"name": title,
              "argv": argv,
              "progress": _entity_progress(ed)},
             _report_step(d)]
    jid = _jobs._new_job(d, "entities", title, steps, lock="entities",
                   meta={"values": vals, "extend_earliest": want_spec or None, "extend_latest": want_hi})
    _jobs._spawn(d / "jobs" / jid)
    return jid
