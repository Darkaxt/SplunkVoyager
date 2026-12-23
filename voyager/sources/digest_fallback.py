"""Guarded child-process fallback analysis and failure tracking for investigation digests."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from voyager.sources import delivery
from voyager.sources.digest_inputs import incident_parts

FAILURE_FILE = "digest_report_failure.json"
LOWERED_DIGEST_RETRIES = 2
_ERROR_CLASSES = frozenset({
    "OSError", "PermissionError", "FileNotFoundError", "TimeoutError", "ConnectionError",
    "MemoryError", "MemoryLimit", "CalledProcessError", "ValueError", "KeyError", "RuntimeError",
    "TypeError", "AttributeError", "IndexError", "ZeroDivisionError", "UnboundLocalError",
    "NameError", "ImportError", "AssertionError", "LookupError",
    "JSONDecodeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "OperationalError", "DatabaseError", "IntegrityError", "ProgrammingError",
    "InterfaceError", "DataError", "StoreFailed", "SystemExit",
})


def _parse_ts(value):
    try:
        stamp = (datetime.fromtimestamp(value, timezone.utc) if type(value) in (int, float)
                 else datetime.fromisoformat(value))
        return stamp.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _is_report_step(step) -> bool:
    if not isinstance(step, dict):
        return False
    argv = step.get("argv") or []
    return ("voyager.analyzers.run" in argv and "incident" in argv) or step.get("name") == "Incident report"


def safe_err_class(raw_cls, limit_phase=None, rc=None) -> str:
    if limit_phase or rc == 137:
        return "MemoryLimit"
    if isinstance(raw_cls, str):
        cls = raw_cls.split(":", 1)[0].strip()
        if cls in _ERROR_CLASSES:
            return cls
    return "error"


def report_failure(ed: Path, base) -> str | None:
    """Allowlisted failure class if the investigation's last report attempt failed for the same base/revision
    on the current build, reading the same job records as status.py plus any recorded guarded digest-fallback failure."""
    from voyager import topup, updater
    ed = Path(ed)
    case = ed.parent if ed.name == "entities" else ed
    cur_rev = topup.revision(ed)
    cur_build = updater.running_build()
    latest = None  # ((end_dt, id_str), outcome, err_cls)

    def consider(key, outcome, err_cls=None):
        nonlocal latest
        if latest is None or key > latest[0]:
            latest = (key, outcome, err_cls)

    jobs_dir = case / "jobs"
    if jobs_dir.is_dir():
        for path in jobs_dir.glob("*/job.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            status = raw.get("status")
            if status in ("queued", "waiting", "running", "stopped"):
                continue
            end = _parse_ts(raw.get("ended"))
            if end is None:
                continue
            jid = path.parent.name
            key = (end, jid)
            meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
            job_build = raw.get("build") or meta.get("build")
            steps = raw.get("steps") if isinstance(raw.get("steps"), list) else []
            if meta.get("topup"):
                trec = {}
                try:
                    tpath = topup.home(case, jid) / topup.RECORD
                    if tpath.is_file():
                        trec = json.loads(tpath.read_text(encoding="utf-8"))
                except (OSError, ValueError, TypeError):
                    trec = {}
                rr = trec.get("report_result") if isinstance(trec, dict) else None
                if rr == "published":
                    consider(key, "ok")
                elif rr == "failed":
                    if not cur_build or job_build == cur_build:
                        err = safe_err_class(trec.get("report_error") or raw.get("error_class"),
                                             trec.get("limit_phase") or raw.get("limit_phase"), raw.get("rc"))
                        consider(key, "failed", err)
                elif status in ("failed", "interrupted") and isinstance(trec, dict) and trec.get("phase") == "local report":
                    if not cur_build or job_build == cur_build:
                        err = safe_err_class(raw.get("error_class") or trec.get("reason"),
                                             raw.get("limit_phase") or trec.get("limit_phase"), raw.get("rc"))
                        consider(key, "failed", err)
                elif status == "done" and isinstance(trec, dict) and trec.get("outcome") in ("ok", "partial"):
                    consider(key, "data")
                continue

            has_report = bool(meta.get("report")) or any(_is_report_step(st) for st in steps)
            if has_report:
                if status == "done":
                    consider(key, "ok")
                elif status in ("failed", "interrupted"):
                    step_idx = raw.get("step")
                    failed_report = (len(steps) <= 1 or bool(meta.get("report"))
                                     or (isinstance(step_idx, int) and 0 <= step_idx < len(steps)
                                         and _is_report_step(steps[step_idx])))
                    if failed_report and (not cur_build or job_build == cur_build):
                        err = safe_err_class(raw.get("error_class"), raw.get("limit_phase"), raw.get("rc"))
                        consider(key, "failed", err)
            elif status == "done" and raw.get("kind") in ("entities", "network", "rebuild"):
                consider(key, "data")

    fpath = ed / FAILURE_FILE
    if fpath.is_file():
        try:
            df = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            df = None
        if (isinstance(df, dict) and df.get("base") == base and df.get("rev") == cur_rev
                and (not cur_build or df.get("build") == cur_build)):
            dend = _parse_ts(df.get("ended"))
            if dend is not None:
                err = safe_err_class(df.get("error_class"), df.get("limit_phase"))
                # A MemoryLimit under a lowered ceiling does not block forever, bounded by LOWERED_DIGEST_RETRIES.
                if not (err == "MemoryLimit" and df.get("limit_lowered") is True
                        and int(df.get("lowered_attempts") or 1) < LOWERED_DIGEST_RETRIES):
                    consider((dend, "digest"), "failed", err)

    if latest is not None and latest[1] == "failed":
        return latest[2]
    return None


def record_failure(ed: Path, base, error_class: str, mg: dict | None = None, *, build: str | None = None) -> None:
    from voyager import memguard, topup, updater
    ed = Path(ed)
    mg = mg if isinstance(mg, dict) else {}
    cur_build = updater.running_build() if build is None else (build or "").strip()
    rec = {
        "base": base,
        "rev": topup.revision(ed),
        "ended": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "error_class": safe_err_class(error_class, mg.get("limit_phase")),
    }
    if cur_build:
        rec["build"] = cur_build
    lp = mg.get("limit_phase")
    if isinstance(lp, str) and lp in memguard.ALLOWED_PHASES:
        rec["limit_phase"] = lp
    la = mg.get("limit_analyzer")
    if isinstance(la, str) and memguard.safe_analyzer(la):
        rec["limit_analyzer"] = la
    if type(mg.get("peak_rss_mb")) is int and mg["peak_rss_mb"] >= 0:
        rec["peak_rss_mb"] = mg["peak_rss_mb"]
    if type(mg.get("cpu_s")) in (int, float) and mg["cpu_s"] >= 0:
        rec["cpu_s"] = mg["cpu_s"]
    if isinstance(mg.get("phase_rss_mb"), dict):
        rec["phase_rss_mb"] = mg["phase_rss_mb"]
    if isinstance(mg.get("phase_cpu_s"), dict):
        rec["phase_cpu_s"] = mg["phase_cpu_s"]
    if mg.get("limit_lowered") is True:
        rec["limit_lowered"] = True
        prev_n = 0
        try:
            prev = json.loads((ed / FAILURE_FILE).read_text(encoding="utf-8"))
            if (isinstance(prev, dict) and prev.get("base") == base and prev.get("rev") == rec["rev"]
                    and prev.get("build") == rec.get("build") and prev.get("limit_lowered") is True):
                prev_n = int(prev.get("lowered_attempts") or 1)
        except (OSError, ValueError, TypeError):
            prev_n = 0
        rec["lowered_attempts"] = prev_n + 1
    try:
        p = ed / FAILURE_FILE
        tmp = p.with_name(FAILURE_FILE + ".tmp")
        tmp.write_text(json.dumps(rec, sort_keys=True), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:
        pass


def analyze_parts(ed, res, base):
    from voyager import memguard
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace as ws_mod
    with memguard.scope("analyze", "incident"):
        res, model, _, _ = incident.prepare(ed, res)
    delivery.stage('snapshot')
    snap_err = ""
    try:
        with memguard.scope("snapshot", "incident"):
            snap = ws_mod.snapshot(res, model, ed=ed)
    except memguard.MemoryLimit:
        raise
    except Exception as exc:                         # noqa: BLE001 - report class + function only, never message/values
        snap = None
        snap_err = f"(summary paragraph unavailable: {type(exc).__name__} in snapshot)"
    with memguard.scope("snapshot", "incident"):
        return incident_parts(ed, res, model, snap, base, snap_err)


def _stop(proc):
    """End our own analysis process and what it started."""
    try:
        import psutil
        for child in psutil.Process(proc.pid).children(recursive=True):
            try:
                child.kill()
            except psutil.Error:
                pass
    except Exception:  # noqa: BLE001 - gone already, or no psutil: the process itself is ended below
        pass
    proc.kill()
    proc.wait(30)


def run_child(ed: Path, base) -> tuple[dict | None, str | None]:
    """Run fallback incident analysis in a memguard-protected child process so a ceiling breach never kills
    the app server process and is recorded cleanly. It stops as soon as any other heavy work waits for the slot (a
    report must never wait hours for its copy); the digest is tried again later. Non-blocking on the slot: raises
    workslot.SlotBusy when heavy work is already running so digest_tick defers without holding result_access."""
    from voyager import updater, workslot
    ed = Path(ed)
    build = updater.running_build()
    root = Path(__file__).resolve().parents[2]
    inv = ed.parent if ed.name == "entities" else ed
    with workslot.heavy_slot(inv.parent, kind="digest", priority="background", inv=inv.name, blocking=False) as slot_tok:
        with tempfile.TemporaryDirectory(prefix="sv-digest-") as tmp:
            td = Path(tmp)
            out_file = td / "parts.json"
            stage_file = td / "stage.json"
            err_file = td / "error.json"
            argv = [sys.executable, "-B", "-m", "voyager.sources.digest_fallback",
                    str(ed), str(out_file), str(stage_file), str(err_file)]
            if base is not None:
                argv += ["--base", repr(float(base))]
            env = dict(os.environ, VOYAGER_STAGE_FILE=str(stage_file), PYTHONIOENCODING="utf-8")
            env[workslot.SLOT_DIR_ENV] = str(inv.parent)
            if slot_tok:
                env[workslot.HELD_ENV] = slot_tok
            kw = {"cwd": str(root), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                  "stderr": subprocess.DEVNULL, "env": env}
            if os.name == "nt":
                kw["creationflags"] = 0x08000000 | 0x00004000
            try:
                proc = subprocess.Popen(argv, **kw)
                try:
                    while proc.poll() is None:
                        if workslot.anyone_waiting(inv.parent):      # it is the last work that may hold up another
                            raise workslot.SlotBusy("The digest gives way to other heavy work")
                        try:
                            proc.wait(2)
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    if proc.poll() is None:
                        _stop(proc)
                rc = proc.returncode
            except OSError as exc:
                err_cls = safe_err_class(type(exc).__name__)
                record_failure(ed, base, err_cls, build=build)
                return None, err_cls
            mg = {}
            mg_path = stage_file.with_name("memguard.json")
            if mg_path.is_file():
                try:
                    mg = json.loads(mg_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    mg = {}
            if rc == 0 and out_file.is_file():
                try:
                    parts = json.loads(out_file.read_text(encoding="utf-8"))
                    if isinstance(parts, dict):
                        return parts, None
                except (OSError, ValueError):
                    pass
            raw_err = None
            if err_file.is_file():
                try:
                    raw_err = json.loads(err_file.read_text(encoding="utf-8")).get("error_class")
                except (OSError, ValueError):
                    raw_err = None
            err_cls = safe_err_class(raw_err, mg.get("limit_phase"), rc)
            record_failure(ed, base, err_cls, mg, build=build)
            return None, err_cls


def resolve(ed, res, base, parts):
    """Return (parts, err_cls). Uses saved parts when valid; otherwise checks prior failures or runs guarded child."""
    if parts is not None and parts.get("base") == base:
        return parts, None
    if ed is not None:
        prior = report_failure(Path(ed), base)
        if prior is not None:
            return None, prior
        delivery.stage("analysis")
        return run_child(Path(ed), base)
    delivery.stage("analysis")
    try:
        return analyze_parts(ed, res, base), None
    except Exception as exc:  # noqa: BLE001 - the digest goes on without the report
        return None, safe_err_class(type(exc).__name__)


def main(argv=None) -> int:
    import shutil
    from voyager import memguard, workslot
    ap = argparse.ArgumentParser()
    ap.add_argument("ed")
    ap.add_argument("out")
    ap.add_argument("stage")
    ap.add_argument("err")
    ap.add_argument("--base", type=float, default=None)
    args = ap.parse_args(argv)
    ed_path = Path(args.ed)
    inv = ed_path.parent if ed_path.name == "entities" else ed_path
    stop_watch = workslot.watch_holder(
        inv.parent,
        on_gone=lambda: shutil.rmtree(Path(args.out).parent, ignore_errors=True),
    )
    guard = memguard.MemoryGuard(on_limit=lambda *_: guard.write_sidecar(args.stage))
    guard.start()
    try:
        parts = analyze_parts(ed_path, None, args.base)
        tmp = Path(args.out).with_name(Path(args.out).name + ".tmp")
        tmp.write_text(json.dumps(parts), encoding="utf-8")
        os.replace(tmp, args.out)
        return 0
    except memguard.MemoryLimit:
        guard.write_sidecar(args.stage)
        raise SystemExit(137)
    except Exception as exc:  # noqa: BLE001 - record exception class only, never message/values
        try:
            Path(args.err).write_text(json.dumps({"error_class": type(exc).__name__}), encoding="utf-8")
        except OSError:
            pass
        return 1
    finally:
        stop_watch.set()
        guard.stop()
        guard.write_sidecar(args.stage)


if __name__ == "__main__":
    raise SystemExit(main())
