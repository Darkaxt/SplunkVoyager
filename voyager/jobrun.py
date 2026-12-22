"""Runs one Voyager job: its steps in order, each a command line, output appended to log.txt.

Started detached by the web app (python -m voyager.jobrun JOB_DIR), so it keeps going when the web app
restarts. State lives in JOB_DIR/job.json; a job that is started again continues at the step it
stopped in (the exporter and the pivot seeding resume their own work from their manifests).
"""
import errno
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from voyager import common

HERE = Path(__file__).resolve().parents[1]          # the repository root
RELOAD_CODE = 42                                    # step exit code asking jobrun to respawn the step on updated code
YIELD_SLOT_CODE = 43                                # step exit code asking jobrun to release the heavy slot and re-wait


def now():
    return datetime.now().isoformat(timespec="seconds")


def read(path):
    for i in range(20):
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            time.sleep(0.2)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def optional(path):
    """Best-effort atomic snapshot for polling; unlike read(), don't wait for an absent file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write(path, data):
    common.write_json_atomic(path, data)


LOCK_TIMEOUT_S = 30        # a job.json lock is held for milliseconds
_LOCK_AT = 1 << 30          # the locked byte lies past any content, so the holder's note stays readable

# Locks are operating-system locks on a lock file held open (a byte range on Windows, flock elsewhere): the
# system releases them when the holder exits or is killed, so there is no stale lock to detect or break, and
# no two processes can both take one over. Lock files are never deleted: on POSIX a waiter could be left
# holding the lock of a deleted file while a newcomer locks a new one.


def _try_lock(fd, *, offset=_LOCK_AT):
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, offset, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as e:
            # The CRT reports a conflicting byte lock as EACCES, usually without winerror.
            winerror = getattr(e, "winerror", None)
            if winerror == 33 or (winerror is None and e.errno == errno.EACCES):
                return False
            raise
    else:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
    return True


def _unlock(fd):
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, _LOCK_AT, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)


class LockBusy(TimeoutError):
    """The operating system reported a competing lock."""


@contextmanager
def locked(path, timeout=LOCK_TIMEOUT_S):
    """Exclusive use of a job file for a read-modify-write: the runner and the web app both change job.json,
    and without this one could write back a copy that misses the other's change."""
    lock = Path(str(path) + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR)
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise LockBusy(f"{lock} stayed locked")
            time.sleep(0.02)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def modify(path, fn):
    """Read a job file, let fn change the dict in place, write it back: all under the file's lock."""
    with locked(path):
        d = read(path)
        fn(d)
        write(path, d)
        return d


def job_process(pid, jid=None):
    """Whether pid is a running Voyager job runner (for job jid, when given). A bare "does the pid exist" is
    not enough: after a restart Windows gives old process numbers to unrelated processes."""
    if not pid:
        return False
    try:
        import psutil
        cmd = " ".join(psutil.Process(int(pid)).cmdline())
    except ImportError:
        return pid_alive(pid)
    except Exception:          # gone, or not ours to inspect
        return False
    return "jobrun" in cmd and (not jid or jid in cmd)     # python -m voyager.jobrun, or a Release 4 runner


def ctime(pid):
    """The start time of process `pid` (what tells it from a later process given the same number), or None."""
    try:
        import psutil
        return psutil.Process(int(pid)).create_time()
    except Exception:
        return None


def launch_state(pid, jid=None, started=None):
    """Whether pid is a runner of the job: "ours", "gone" (no such process, or proven another one), or "unknown": a
    process exists under that number but cannot be identified (its command line refused). A denied or failed
    inspection never counts as gone. `started`: the runner's start time as recorded at its launch.

    The process is inspected once (its start time read once, its command line tried once) and every rule below uses
    those values: a recorded start time that differs from the process's is another process ("gone"), whatever its
    command line says (job ids repeat across cases); else a readable command line decides (this job's runner:
    "ours", anything else: "gone"); a refused one is "ours" when the recorded start time matches, "unknown" when
    none is recorded. No such process: "gone"."""
    if not pid:
        return "gone"
    try:
        import psutil
    except ImportError:
        return "unknown" if pid_alive(pid) else "gone"
    try:
        p = psutil.Process(int(pid))
    except psutil.NoSuchProcess:
        return "gone"
    except Exception:
        return "unknown" if pid_alive(pid) else "gone"
    try:
        ct = p.create_time()
    except psutil.NoSuchProcess:
        return "gone"
    except Exception:
        ct = None
    try:
        cmd = " ".join(p.cmdline())
    except psutil.NoSuchProcess:
        return "gone"
    except Exception:
        cmd = None
    if started is not None and ct is not None and abs(ct - float(started)) >= 0.01:
        return "gone"
    if cmd is not None:
        return "ours" if "jobrun" in cmd and (not jid or jid in cmd) else "gone"
    return "ours" if started is not None and ct is not None else "unknown"


QUEUED_GRACE_S = 120


def active(job, jid):
    status = job.get("status")
    if status in ("running", "waiting"):
        return job_process(job.get("pid"), jid)
    if status != "queued":
        return False
    runner = job.get("runner_worker") or job.get("runner")
    if runner:
        return job_process(runner, jid)
    try:
        age = (datetime.now() - datetime.fromisoformat(job.get("queued_at") or job.get("created"))).total_seconds()
    except (TypeError, ValueError):
        age = 0
    return age <= QUEUED_GRACE_S


def pid_alive(pid):
    if not pid:
        return False
    try:
        import psutil
        return psutil.pid_exists(int(pid))
    except ImportError:  # never os.kill(pid, 0) on Windows: it terminates the process
        return os.name != "nt" and _posix_alive(pid)


def _posix_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


class Job:
    def __init__(self, job_dir):
        self.dir = Path(job_dir)
        self.path = self.dir / "job.json"
        self.log = open(self.dir / "log.txt", "a", encoding="utf-8", buffering=1)
        self.child = None
        self.lock_path = None
        self.lock_fd = None

    def update(self, **kv):
        return modify(self.path, lambda d: d.update(kv))

    def say(self, msg):
        self.log.write(f"[{datetime.now():%H:%M:%S}] {msg}\n")

    def acquire(self, lock):
        """One job at a time per lock name in an investigation (e.g. jobs writing the same pivot case)."""
        self.lock_path = self.dir.parent.parent / f".{lock}.lock"
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR)
        try:
            self._wait_for_lock(fd, lock)
        except BaseException:
            os.close(fd)
            raise
        # who holds it, for the waiting message of other jobs (the lock itself is the open file)
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()} {self.dir.name}".encode())
        self.lock_fd = fd

    def _wait_for_lock(self, fd, lock):
        # Windows frees a killed holder's lock shortly after the process ends, not at once: a short grace
        # before telling that this job waits
        first, told = time.time(), 0
        while not _try_lock(fd):
            if time.time() - first > 3 and (not told or time.time() - told > 600):
                try:
                    parts = (self.lock_path.read_text() or "0").split()
                    holder, holder_job = int(parts[0]), (parts[1] if len(parts) > 1 else None)
                except (OSError, ValueError, IndexError):
                    holder, holder_job = 0, None
                who = holder_job or f"process {holder}"
                try:
                    hj = json.loads((self.dir.parent / holder_job / "job.json").read_text(encoding="utf-8")) if holder_job else {}
                except (OSError, ValueError):
                    hj = {}
                self.say(f"Waiting for the {lock} job {who}" + (f" ({hj.get('title')}, {hj.get('status')})" if hj else "")
                         + " of this investigation to finish; stop it to go ahead")
                if not told:
                    self.update(status="waiting")
                told = time.time()
            time.sleep(0.5)

    def release(self):
        fd, self.lock_fd = self.lock_fd, None
        if fd is not None:
            try:
                os.ftruncate(fd, 0)
                _unlock(fd)
            except OSError:
                pass
            finally:
                os.close(fd)

    def stop(self, *_):
        if self.child and self.child.poll() is None:
            self.child.terminate()
        self.say("Stopped.")
        try:
            from voyager import keep_awake
            keep_awake.release(force=True)
        except Exception:
            pass
        self.release()
        self.update(status="stopped", ended=now(), pid=None, waiting_reason=None, waiting_kind=None)
        sys.exit(1)

    def _wait_for_compaction(self, still_queued=lambda: True):
        """The compactor yields to queued work; a revoked worker must not wait or claim the next attempt."""
        from voyager import storage_compact
        inv, told = self.dir.parent.parent, False
        while storage_compact.is_compaction_locked(inv):
            if not still_queued():
                return
            if not told:
                self.say("Waiting for the storage compaction of this investigation to stop at its next safe point")
                told = True
            time.sleep(1)

    def _claim_topup(self, job, inv, pid):
        if not (job.get("meta") or {}).get("topup"):
            return True
        from voyager import topup
        rec = topup.Record(topup.home(inv, self.dir.name) / topup.RECORD)
        if not topup.claimable(rec.data):
            self.update(status="interrupted", ended=now(), pid=None)
            return False
        rec.save(runner=pid, runner_ctime=ctime(pid))
        return True

    def _run_step(self, d, i, st, inv, inv_name, priority, env):
        """Execute one step, handling heavy-slot waiting/stop/yield and code reloads."""
        from contextlib import nullcontext
        from voyager import archive, workslot

        heavy_kind = workslot.step_heavy_kind(st.get("argv"))
        step_priority = priority

        def _stop_wait():
            if archive.archived(inv, self.dir.name) is not None:
                return "the investigation is archived"
            if d.get("kind") == "compact" and optional(self.dir / "yield.json").get("reason") == "stopped by you":
                return "stopped by you"
            if optional(self.path).get("status") == "stopped":
                return "stopped"
            return None

        while True:
            slot_cm = (
                workslot.heavy_slot(
                    inv.parent, kind=heavy_kind, priority=step_priority, inv=inv.name,
                    inv_name=inv_name, job=self.dir.name, job_dir=self.dir,
                    stop=_stop_wait, on_wait=lambda r, _k: self.say(r),
                    wait_for_full_ceiling=bool((d.get("meta") or {}).get("retry_after_lowered_memory")),
                )
                if heavy_kind else nullcontext()
            )
            try:
                with slot_cm as slot_tok:
                    step_env = dict(env)
                    if heavy_kind and slot_tok:
                        step_env[workslot.HELD_ENV] = slot_tok
                    else:
                        step_env.pop(workslot.HELD_ENV, None)
                    self.update(step=i, step_started=time.time(), status="running",
                                waiting_reason=None, waiting_kind=None)
                    self.say(f"== step {i + 1}/{len(d['steps'])}: {st['name']}")
                    reloads, last_reload = 0, 0.0
                    while True:
                        argv = resolve_argv(st["argv"])
                        self.child = subprocess.Popen(argv, cwd=st.get("cwd") or str(HERE), stdout=self.log,
                                                      stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=step_env)
                        rc = self.child.wait()
                        if rc == RELOAD_CODE and archive.archived(inv, self.dir.name) is not None:
                            self.say(f"Step '{st['name']}' not restarted: the investigation is archived.")
                            self.update(status="stopped", ended=now(), pid=None)
                            return None
                        if rc == RELOAD_CODE:
                            reloads += 1
                            now_t = time.time()
                            if now_t - last_reload < 2.0 and reloads > 5:
                                self.say(f"Step '{st['name']}' stopped after {reloads} rapid reloads.")
                                break
                            last_reload = now_t
                            self.say(f"Step '{st['name']}' reloading on updated code (#{reloads}).")
                            continue
                        break
            except workslot.SlotBusy as why:
                self.say("Stopped at a safe point." if str(why) == "stopped by you" else f"Stopped while waiting: {why}.")
                self.update(status="stopped", rc=0 if d.get("kind") == "compact" else 1,
                            ended=now(), pid=None, waiting_reason=None, waiting_kind=None)
                return None
            if rc == YIELD_SLOT_CODE:
                if archive.archived(inv, self.dir.name) is not None:
                    self.say(f"Step '{st['name']}' stopped after yielding: the investigation is archived.")
                    self.update(status="stopped", ended=now(), pid=None)
                    return None
                if optional(self.dir / "yield.json").get("reason") == "stopped by you":
                    self.say("Stopped at a safe point.")
                    self.update(status="stopped", rc=0, ended=now(), pid=None)
                    return None
                self.say("Yielded heavy slot to a waiting user job; waiting to resume from safe point.")
                step_priority = "background"
                time.sleep(0.15)
                continue
            return rc

    def _memguard_extra(self, *, failure=False):
        mg = optional(self.dir / "memguard.json")
        extra = {}
        if isinstance(mg.get("peak_rss_mb"), int):
            extra["peak_rss_mb"] = mg["peak_rss_mb"]
        if isinstance(mg.get("phase_rss_mb"), dict):
            extra["phase_rss_mb"] = mg["phase_rss_mb"]
        if isinstance(mg.get("cpu_s"), (int, float)) and not isinstance(mg.get("cpu_s"), bool):
            extra["cpu_s"] = mg["cpu_s"]
        if isinstance(mg.get("phase_cpu_s"), dict):
            extra["phase_cpu_s"] = mg["phase_cpu_s"]
        if failure:
            if mg.get("limit_phase"):
                extra["limit_phase"] = mg["limit_phase"]
            if mg.get("limit_analyzer"):
                extra["limit_analyzer"] = mg["limit_analyzer"]
            if isinstance(mg.get("limit_frames"), list):
                from voyager import memguard as _mg
                lf = _mg.safe_frames(mg["limit_frames"])
                if lf:
                    extra["limit_frames"] = lf
            if mg.get("limit_lowered") is True:
                extra["limit_lowered"] = True
        return mg, extra

    def run(self, launch_id=None):
        from voyager import archive, keep_awake, rebuild
        inv = self.dir.parent.parent
        pid = os.getpid()

        def owns(job):
            if job.get("status") != "queued" or job.get("runner_worker") not in (None, pid):
                return False
            if launch_id:
                return job.get("launch_id") == launch_id
            return not any(job.get(k) for k in ("launch_id", "runner", "runner_required"))

        def queued():
            job = optional(self.path)
            if not owns(job):
                self.say("Runner did not start: its launch no longer owns the queued job.")
                return None
            if archive.archived(inv, self.dir.name) is not None:    # queued before the case was archived
                self.say("Not started: the investigation is archived.")
                self.update(status="stopped", ended=now(), pid=None)
                return None
            rebuild.require_available(inv, self.dir.name)
            return job

        with rebuild.admission(inv):
            job = queued()
            if job is None or not self._claim_topup(job, inv, pid):
                return 1
            self.update(runner_worker=pid, runner_worker_ctime=ctime(pid))
            common.check_version(job, "This job")
        if job.get("kind") not in ("compact", "rebuild"):
            self._wait_for_compaction(lambda: owns(optional(self.path)))
        with rebuild.admission(inv):
            if queued() is None:
                return 1
            d = self.update(status="running", pid=pid, pid_ctime=ctime(pid), started=now(), ended=None, rc=None,
                            error=None, error_class=None)
        if d.get("kind") == "discard":
            from app.services.workbench.compaction import run_discard
            try:
                freed = run_discard(inv, self.dir.name, d["meta"])
            except (RuntimeError, ValueError, OSError) as exc:
                error = str(exc) if not isinstance(exc, OSError) else f"Storage access failed (OS error {exc.errno})"
                self.say(error)
                self.update(status="failed", rc=1, ended=now(), pid=None, error=error, error_class=type(exc).__name__)
                return 1
            self.say(f"Discarded {freed:,} bytes of conversion scratch.")
            self.update(status="done", step=1, rc=0, ended=now(), pid=None, freed_bytes=freed)
            return 0
        for sig in (signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if sig:
                signal.signal(sig, self.stop)
        held_awake = False
        try:
            if keep_awake.is_enabled():
                keep_awake.acquire(display=True)
                held_awake = True
            if d.get("lock"):
                self.acquire(d["lock"])
                self.update(status="running")
            if d.get("kind") == "rebuild":
                from app.services.workbench import prepare_rebuild_job

                def waiting():
                    self.update(status="waiting", waiting_for_results=True)
                    self.say("Waiting for investigation result access.")

                def waiting_for_compaction():
                    self.update(status="waiting", waiting_for_results=False, waiting_for_compaction=True)
                    self.say("Waiting for storage compaction.")

                try:
                    prepare_rebuild_job(inv, self.dir.name, waiting, waiting_for_compaction)
                except (RuntimeError, ValueError, OSError) as e:
                    self.say(f"Rebuild preparation failed: {e}")
                    message = str(e) if isinstance(e, rebuild.ResultAccessError) else "Rebuild preparation failed; see job log."
                    self.update(status="failed", rc=1, ended=now(), pid=None, error=message,
                                error_class=type(e).__name__)
                    return 1
                self.update(status="running", waiting_for_results=False, waiting_for_compaction=False)
            env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
            env["PYTHONPATH"] = os.pathsep.join(p for p in (str(HERE), env.get("PYTHONPATH")) if p)   # python -m voyager.x
            from voyager import workslot
            meta = d.get("meta") or {}
            priority = ("background" if meta.get("priority") == "background" or meta.get("by") == "automatic"
                        else "user")
            inv_name = (optional(inv / "investigation.json").get("name") or inv.name)
            env[workslot.SLOT_DIR_ENV] = str(inv.parent)
            env[workslot.JOB_DIR_ENV] = str(self.dir)
            env[workslot.PRIORITY_ENV] = priority
            env[workslot.INV_ENV] = inv.name
            env[workslot.INV_NAME_ENV] = inv_name
            for i in range(d.get("step", 0), len(d["steps"])):
                st = d["steps"][i]
                if archive.archived(inv, self.dir.name) is not None:  # a Stop this runner missed: no further step
                    self.say(f"Stopped before step {i + 1}: the investigation is archived.")
                    self.update(status="stopped", ended=now(), pid=None)
                    return 0
                if keep_awake.is_enabled():
                    if not held_awake:
                        keep_awake.acquire(display=True)
                        held_awake = True
                    else:
                        keep_awake.set_execution_state(keep_awake.ACTIVE_FLAGS)
                elif held_awake:
                    keep_awake.release()
                    held_awake = False
                try:
                    (self.dir / "stage.json").unlink(missing_ok=True)   # the last step's stage is not this one's
                except OSError:                 # the server reading it (Windows): the next stage overwrites it
                    pass
                env["VOYAGER_STAGE_FILE"] = str(self.dir / "stage.json")
                rc = self._run_step(d, i, st, inv, inv_name, priority, env)
                if rc is None:
                    return 0
                if d.get("kind") == "compact" and optional(self.dir / "outcome.json").get("status") == "stopped":
                    self.say("Stopped at a safe point.")
                    self.update(status="stopped", rc=0, ended=now(), pid=None)
                    return 0
                if rc != 0 and archive.archived(inv, self.dir.name) is not None:
                    # archived while it ran: the flag is written before the Stops, so a step reaching a write
                    # in between is refused there (a report's publish); the archive caused it, not a failure
                    self.say(f"Step '{st['name']}' ended (exit {rc}): the investigation is archived.")
                    self.update(status="stopped", ended=now(), pid=None)
                    return 0
                if rc != 0:
                    mg, extra = self._memguard_extra(failure=True)
                    err_cls = "MemoryLimit" if (mg.get("limit_phase") or rc == 137) else None
                    self.say(f"Step '{st['name']}' failed (exit {rc}).")
                    self.update(status="failed", rc=rc, ended=now(), pid=None,
                                error=f"step '{st['name']}' failed (exit {rc})", error_class=err_cls, **extra)
                    return rc
            _, extra = self._memguard_extra()
            self.say("Done.")
            self.update(status="done", step=len(d["steps"]), rc=0, ended=now(), pid=None, **extra)
            return 0
        finally:
            if held_awake:
                keep_awake.release()
            self.release()


def resolve_argv(argv):
    """Resolve stored workbench arguments using the running interpreter and current module layout."""
    return _modern([sys.executable if a == "{python}" else a for a in argv])


def _modern(argv):
    """A step of a Release 4 job names a library script by path; it runs as the package module now (U1)."""
    if len(argv) < 2 or not argv[1].endswith(".py"):
        return argv
    try:
        rel = Path(argv[1]).resolve().relative_to(HERE)
    except ValueError:
        return argv
    if rel.parts[0] != "voyager":
        if len(rel.parts) != 1 or not (HERE / "voyager" / rel.name).is_file():
            return argv
        rel = Path("voyager") / rel.name
    return [argv[0], "-m", ".".join(rel.with_suffix("").parts), *argv[2:]]


def main():
    return Job(sys.argv[1]).run(sys.argv[2] if len(sys.argv) > 2 else None)


if __name__ == "__main__":
    sys.exit(main())
