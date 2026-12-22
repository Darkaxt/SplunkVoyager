"""Compacting one investigation end to end (network runs, legacy parts, mapper.db), its kept outcome record,
and the command line entry."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from voyager import jobrun, progress
from voyager.storage_compact.common import LAST_FILE
from voyager.storage_compact import common, locking, network, recovery, reclaim, prune, inspection
from voyager.voyager_settings import env


def last_compaction(inv_dir):
    """The last compaction's outcome on this investigation (who, when, done/failed/skipped, bytes returned to the
    disk, and why nothing was returned), or None."""
    try:
        rec = json.loads((Path(inv_dir) / LAST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def _outcome_reason(res: dict) -> str:
    if res.get("failed") or res.get("aborted"):
        return str(res.get("reason") or "it did not complete")
    if res.get("recovered") and not res.get("rounds") and res.get("reason"):
        return res["reason"]
    if res.get("reclaimed_bytes"):
        return ""
    kept = [r["run"] for r in res.get("network") or [] if not r.get("reclaimed_bytes")]
    why = []
    if kept:
        why.append(f"the raw requests of network run {', '.join(kept)} are not proven covered by its derived files, "
                   "so they were kept")
    m = res.get("mapper") or {}
    if m.get("reusable_bytes"):
        why.append("space freed inside the entity database stays there for new pulls (not enough free disk to "
                   "rewrite it)")
    return "; ".join(why) or "nothing was found that could be removed"


def _compaction_status(res):
    if res.get("failed"):
        return "failed"
    return "stopped" if res.get("aborted") else "done"


def compact_investigation(inv_dir, *, by: str = "Compact", **kw) -> dict:
    """Compact one investigation (see _compact_investigation) and keep the outcome with it for the page."""
    inv = Path(inv_dir)
    refused = (inv / "entities").is_dir() and recovery._recovery_status(inv / "entities")[0]
    res = _compact_investigation(inv, **kw)
    if kw.get("recovery_only") or (refused and not res.get("recovered")) or res.get("busy"):          # refused before touching anything: the tree stays as it was
        return res
    status = _compaction_status(res)
    # interrupted (stopped, a job came) or transient (database busy, disk low: aborted without failing): worth
    # another try as it is; a failure otherwise repeats until the investigation changes
    retry = bool((res.get("aborted") and not res.get("failed")) or (res.get("mapper") or {}).get("retry_later"))
    rec = {"when": time.strftime("%Y-%m-%dT%H:%M:%S"), "by": by, "status": status,
           "reclaimed_bytes": int(res.get("reclaimed_bytes") or 0), "reason": _outcome_reason(res),
           "reusable_bytes": int(res.get("reusable_bytes") or 0), "recovered": bool(res.get("recovered")),
           "retry": retry, "identity": inspection.identity(inv)}
    tmp = inv / (LAST_FILE + ".tmp")
    try:
        tmp.write_text(json.dumps(rec), encoding="utf-8")
        os.replace(tmp, inv / LAST_FILE)
    except OSError:
        tmp.unlink(missing_ok=True)
    return res


def _compact_investigation(inv_dir, *, busy_runs=None, pre_swap_check=None, swap_lock=None, log=None,
                           recovery_only=False, convert=False) -> dict:
    """Run all three proof-preserving compaction passes on one investigation.
    Acquires the per-investigation exclusive OS lock (`entities/compact.lock`) FIRST and refuses
    the ENTIRE investigation (before network, legacy-part, or mapper passes) if another compactor
    holds the lock or if an outstanding `mapper.backup.db` recovery copy exists (even when
    `mapper.db` is absent)."""
    log = log or (lambda _m: None)
    inv = Path(inv_dir)
    ed = inv / "entities"
    busy = set(busy_runs or ())
    before = common._dir_size(inv, skip_jobs=True)

    lock = locking._InvCompactLock(locking._lock_path_for(inv))
    if not lock.acquire():
        msg = "compaction already running on this investigation"
        log(f"Skipping compaction of {inv.name}: {msg}")
        return {
            "slug": inv.name,
            "bytes_before": before,
            "bytes_after": before,
            "reclaimed_bytes": 0,
            "failed": True,
            "aborted": True,
            "busy": True,
            "recovery_pending": recovery._recovery_status(ed)[0],
            "reason": msg,
            "network": [],
            "legacy_parts": {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0},
            "mapper": {"reclaimed_bytes": 0, "vacuumed": False, "aborted": True, "failed": True,
                       "busy": True, "recovery_pending": recovery._recovery_status(ed)[0], "reason": msg},
        }
    try:
        net_results = []
        parts_res = {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
        recovered = False

        def yielded(*, initial=False):
            if pre_swap_check is None or pre_swap_check():
                return None
            msg = locking._stop_reason(pre_swap_check, 0)
            log(f"Compaction of {inv.name}: {msg}")
            after = common._dir_size(inv, skip_jobs=True)
            # A different writer present at admission isn't a case attempt.
            busy_now = initial and getattr(pre_swap_check, "competing", not isinstance(pre_swap_check, locking.JobCheck))
            return {"slug": inv.name, "bytes_before": before, "bytes_after": after,
                    "reclaimed_bytes": max(0, before - after), "failed": False, "aborted": True,
                    "busy": busy_now, "recovery_pending": recovery._recovery_status(ed)[0], "reason": msg,
                    "network": net_results, "legacy_parts": parts_res, "mapper": {}, "recovered": recovered}

        if (stop := yielded(initial=True)) is not None:
            return stop
        if isinstance(pre_swap_check, locking.JobCheck) and (owner := recovery.interrupted_undo(inv, pre_swap_check.jd)):
            recovered = recovery._recover_interrupted_undo(ed, owner, log)
            # Recovery removes the old undo; do not log its temporary bytes as new savings.
            before = common._dir_size(inv, skip_jobs=True)
        rec_pending, rec_reason = recovery._recovery_status(ed)
        if rec_pending:
            log(f"Refusing compaction of {inv.name}: {rec_reason}")
            return {"slug": inv.name, "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
                    "failed": True, "aborted": True, "busy": False, "recovery_pending": True, "reason": rec_reason,
                    "network": net_results, "legacy_parts": parts_res,
                    "mapper": {"reclaimed_bytes": 0, "vacuumed": False, "aborted": True, "failed": True,
                               "busy": False, "recovery_pending": True, "reason": rec_reason}}

        nd_root = inv / "network"
        if recovery_only:
            # an unfinished conversion install is undone too: recovery, never a conversion (#81)
            for d in (sorted(nd_root.iterdir()) if nd_root.is_dir() else ()):
                if d.is_dir() and network.journal_state(d) == "installing":
                    from voyager import network_stream
                    cv = network_stream.convert_export(d, log=log, recover_only=True)
                    net_results.append({"run": d.name, **cv})
                    recovered = recovered or bool(cv.get("recovered"))
            return {"slug": inv.name, "bytes_before": before, "bytes_after": common._dir_size(inv, skip_jobs=True),
                    "reclaimed_bytes": 0, "recovered": recovered, "network": net_results,
                    "reason": "Interrupted round recovered" if recovered else "No interrupted round"}

        if nd_root.is_dir():
            from voyager import network_stream
            # an export-era run is converted only when asked; its unfinished install or proven removal is settled
            runs = [d for d in sorted(nd_root.iterdir()) if d.is_dir() and d.name not in busy and network._net_pending(d)
                    and (convert or network._converting(d) or not network_stream.export_run(d))]
            for i, d in enumerate(runs, 1):
                if (stop := yielded()) is not None:
                    return stop
                progress.stage(f"network run {i}/{len(runs)}", done=i - 1, total=len(runs))
                if network._kept_no_op(d) and not network._converting(d):
                    net_results.append({"run": d.name, "kept": True, "reclaimed_bytes": 0})
                    continue
                # One newly converted window is a unit: a waiting update gets its yield after it (#64).
                net_res = network.compact_network_run(
                    d, log=log, stop=None if pre_swap_check is None else (lambda: not pre_swap_check()),
                    after_window=pre_swap_check.completed_unit if isinstance(pre_swap_check, locking.JobCheck) else None,
                    convert=convert)
                net_results.append({"run": d.name, **net_res})
                if isinstance(pre_swap_check, locking.JobCheck) and (
                        net_res.get("reclaimed_bytes") or net_res.get("removed_files") or net_res.get("converted")):
                    pre_swap_check.unit_done = True

        if (stop := yielded()) is not None:
            return stop
        progress.stage("legacy parts")
        if ed.is_dir():
            after_unit = pre_swap_check.completed_unit if isinstance(pre_swap_check, locking.JobCheck) else None
            parts_res = reclaim.compact_legacy_entity_parts(ed, log=log, after_unit=after_unit)
        if (stop := yielded()) is not None:
            return stop
        mapper_res = (
            prune.compact_mapper_db(ed, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log)
            if (ed / "mapper.db").is_file()
            else {"reclaimed_bytes": 0, "vacuumed": False, "aborted": False, "failed": False, "busy": False,
                  "recovery_pending": recovery._recovery_status(ed)[0], "reason": ""}
        )

        after = common._dir_size(inv, skip_jobs=True)
        net_bad = [r for r in net_results if r.get("failed") or r.get("aborted")]
        reasons = [str(mapper_res["reason"])] if mapper_res.get("reason") else []
        reasons += [f"network run {r['run']}: {r.get('reason') or 'not completed'}" for r in net_bad]
        return {
            "slug": inv.name,
            "bytes_before": before,
            "bytes_after": after,
            "reclaimed_bytes": max(0, before - after),
            "failed": bool(mapper_res.get("failed")) or any(r.get("failed") for r in net_bad),
            "aborted": bool(mapper_res.get("aborted")) or any(r.get("aborted") for r in net_bad),
            "busy": bool(mapper_res.get("busy")),
            "recovery_pending": bool(mapper_res.get("recovery_pending")),
            "reason": "; ".join(reasons),
            "network": net_results,
            "legacy_parts": parts_res,
            "mapper": mapper_res,
            "rounds": mapper_res.get("rounds", 0),
            "reusable_bytes": mapper_res.get("reusable_bytes", 0),
            "recovered": recovered,
        }
    finally:
        lock.release()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Inspect or compact a SplunkVoyager investigation safely.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect", "compact"):
        p = sub.add_parser(name)
        p.add_argument("inv_dir", help="Path to an investigation directory")
        if name == "compact":
            p.add_argument("--automatic", action="store_true", help="Run as automatic storage compaction")
            p.add_argument("--recover-only", action="store_true", help="Recover an interrupted job without pruning")
            p.add_argument("--convert", action="store_true",
                           help="Also convert export-era network runs (needs extra disk while it runs)")
    a = ap.parse_args(argv)
    if a.cmd == "inspect":
        print(json.dumps(inspection.inspect_investigation(a.inv_dir), indent=2))
        return 0
    stage_file = env(progress.ENV)
    jd = Path(stage_file).parent if stage_file else None
    inv = Path(a.inv_dir)
    if (jd is not None and jd.parent.resolve() == (inv / "jobs").resolve()
            and jobrun.optional(jd / "job.json").get("kind") == "compact"):
        jd = inv / "jobs" / jd.name
    else:
        jd = None
    from voyager import workslot
    check = locking.JobCheck(jd) if jd else None
    with workslot.heavy_slot(inv.parent, kind="compact", priority="background" if a.automatic else "user", inv=inv.name):
        res = compact_investigation(inv, by="automatic" if a.automatic else "Compact",
                                    pre_swap_check=check, recovery_only=a.recover_only,
                                    convert=a.convert,
                                    log=lambda m: print(m, file=sys.stderr))
    res["status"] = _compaction_status(res)
    owner_stopped = jd is not None and jobrun.optional(jd / "yield.json").get("reason") == "stopped by you"
    if (not a.automatic and jd is not None and check is not None
            and check.reason == locking.SLOT_YIELD_REASON
            and res.get("aborted") and not res.get("failed") and not owner_stopped):
        print(json.dumps(res, indent=2))
        return jobrun.YIELD_SLOT_CODE
    if jd:
        outcome = {k: res.get(k, 0) for k in ("reclaimed_bytes", "reusable_bytes", "rounds", "bytes_before", "bytes_after")}
        outcome.update({k: bool(res.get(k)) for k in ("failed", "aborted", "busy", "recovered")})
        jobrun.write(jd / "outcome.json", {**outcome, "status": res["status"], "reason": _outcome_reason(res)})
    print(json.dumps(res, indent=2))
    if res.get("failed"):
        if res.get("reason"):
            print(f"ERROR: Compaction failed: {res['reason']}", file=sys.stderr)
        return 1
    return 0
