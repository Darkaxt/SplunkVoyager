"""Runs one Voyager job: its steps in order, each a command line, output appended to log.txt.

Started detached by the web app (python jobrun.py JOB_DIR), so it keeps going when the web app
restarts. State lives in JOB_DIR/job.json; a job that is started again continues at the step it
stopped in (the exporter and the pivot seeding resume their own work from their manifests).
"""
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


def now():
    return datetime.now().isoformat(timespec="seconds")


def read(path):
    for i in range(20):
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            time.sleep(0.2)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, data):
    path = Path(path)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    for i in range(40):  # Windows: antivirus or a reader can hold the file for a moment
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.25)
    # never write over the file in place: a reader would see it half written, a crash would leave it so
    tmp.unlink(missing_ok=True)
    raise PermissionError(f"could not replace {path}: the file stayed in use")


LOCK_STALE_S = 30           # a job.json lock is held for milliseconds; older ones were left by a killed process


@contextmanager
def locked(path, timeout=LOCK_STALE_S):
    """Exclusive use of a job file for a read-modify-write: the runner and the web app both change job.json,
    and without this one could write back a copy that misses the other's change."""
    lock = Path(str(path) + ".lock")
    deadline = time.time() + timeout
    while True:
        try:
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > LOCK_STALE_S:
                    lock.unlink(missing_ok=True)
                    continue
            except OSError:
                continue            # released meanwhile
            if time.time() > deadline:
                raise TimeoutError(f"{lock} stayed locked")
            time.sleep(0.02)
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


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
    return "jobrun.py" in cmd and (not jid or jid in cmd)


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

    def update(self, **kv):
        return modify(self.path, lambda d: d.update(kv))

    def say(self, msg):
        self.log.write(f"[{datetime.now():%H:%M:%S}] {msg}\n")

    def acquire(self, lock):
        """One job at a time per lock name in an investigation (e.g. jobs writing the same pivot case)."""
        self.lock_path = self.dir.parent.parent / f".{lock}.lock"
        told = 0
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{os.getpid()} {self.dir.name}".encode())
                os.close(fd)
                return
            except FileExistsError:
                try:
                    parts = (self.lock_path.read_text() or "0").split()
                    holder, holder_job = int(parts[0]), (parts[1] if len(parts) > 1 else None)
                except (OSError, ValueError, IndexError):
                    holder, holder_job = 0, None
                if not job_process(holder, holder_job):
                    self.say(f"Lock left by a job that is no longer running ({holder_job or 'process ' + str(holder)}); "
                             f"taking it.")
                    self.lock_path.unlink(missing_ok=True)
                    continue
                if not told or time.time() - told > 600:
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
                time.sleep(5)

    def release(self):
        if self.lock_path:
            try:
                if self.lock_path.read_text().split()[0] == str(os.getpid()):
                    self.lock_path.unlink()
            except OSError:
                pass

    def stop(self, *_):
        if self.child and self.child.poll() is None:
            self.child.terminate()
        self.say("Stopped.")
        self.release()
        self.update(status="stopped", ended=now(), pid=None)
        sys.exit(1)

    def run(self):
        d = self.update(status="running", pid=os.getpid(), started=now(), ended=None, rc=None, error=None)
        for sig in (signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if sig:
                signal.signal(sig, self.stop)
        if d.get("lock"):
            self.acquire(d["lock"])
            self.update(status="running")
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        try:
            for i in range(d.get("step", 0), len(d["steps"])):
                st = d["steps"][i]
                self.update(step=i, step_started=time.time())
                self.say(f"== step {i + 1}/{len(d['steps'])}: {st['name']}")
                argv = [sys.executable if a == "{python}" else a for a in st["argv"]]
                self.child = subprocess.Popen(argv, cwd=st.get("cwd") or str(HERE), stdout=self.log,
                                              stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
                rc = self.child.wait()
                if rc != 0:
                    self.say(f"Step '{st['name']}' failed (exit {rc}).")
                    self.update(status="failed", rc=rc, ended=now(), pid=None,
                                error=f"step '{st['name']}' failed (exit {rc})")
                    return rc
            self.say("Done.")
            self.update(status="done", step=len(d["steps"]), rc=0, ended=now(), pid=None)
            return 0
        finally:
            self.release()


if __name__ == "__main__":
    sys.exit(Job(sys.argv[1]).run())
