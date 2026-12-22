"""The jobs queued, waiting or running now, across every investigation and the source profiler, for the console."""
from pathlib import Path

from . import jobs as _jobs
from .core import _read

LIVE = ("running", "waiting", "queued")


class RunningJobs:
    """Reads a job's file again only when it changed: an investigation keeps hundreds of finished jobs, and reading
    them all took seconds on a busy laptop. One thread calls it."""

    def __init__(self, inv_root, sources_dir=None):
        self.inv_root = Path(inv_root)
        self.sources_dir = Path(sources_dir) if sources_dir is not None else None
        self._seen = {}                             # job.json -> (its stamp, whether it can be live, its record)

    def _cases(self):
        for meta in sorted(self.inv_root.glob("*/investigation.json")):
            yield meta.parent, False
        if self.sources_dir is not None:
            yield self.sources_dir, True

    def __call__(self):
        """[{profiler, name, title, status, started, step, steps, step_name, stage, done, total, reason}], running
        jobs first, then the waiting and the queued ones, each in the order they started."""
        seen, rows = {}, []
        for case, profiler in self._cases():
            name = None
            for path in (case / "jobs").glob("*/job.json"):
                try:
                    st = path.stat()
                except OSError:
                    continue
                stamp = (st.st_mtime_ns, st.st_size)
                known = self._seen.get(path)
                if known is None or known[0] != stamp:
                    raw = _read(path, None)
                    if not isinstance(raw, dict):   # being replaced: read at the next pass
                        continue
                    live = raw.get("status") in LIVE
                    known = (stamp, live, raw if live else None)
                seen[path] = known
                if not known[1]:
                    continue
                try:
                    job = _jobs.job_status(case, path.parent.name, tail=0, record=known[2])
                except Exception:                   # one odd record never hides the other jobs: listed bare (#315)
                    job = {"status": known[2]["status"], "title": "Job with an unreadable record"}
                if job["status"] not in LIVE:       # its runner is gone
                    continue
                if name is None:
                    name = "Sources" if profiler else (_read(case / "investigation.json", {}) or {}).get("name") or case.name
                rows.append(self._row(job, name, profiler))
        self._seen = seen
        rows.sort(key=lambda r: (LIVE.index(r["status"]), r["started"] or "", r["name"]))
        return rows

    @staticmethod
    def _row(job, name, profiler):
        steps = job.get("steps") or []
        at = min(job.get("step") or 0, max(0, len(steps) - 1))
        stage, progress = job.get("stage") or {}, job.get("progress") or {}
        title, step_name = str(job.get("title") or job.get("kind") or "Job"), str(steps[at]) if steps else ""
        values = (job.get("meta") or {}).get("values")
        if values:                                  # both name what is searched, a leaked password too (#316)
            title = "Search 1 value" if len(values) == 1 else f"Search {len(values):,} values"
            step_name = "Search" if step_name.startswith("Search") else step_name
        counted = stage if stage.get("total") else progress
        return {"profiler": profiler, "name": str(name), "title": title,
                "status": job["status"], "started": job.get("started") or job.get("created"),
                "step": at + 1 if steps else 0, "steps": len(steps), "step_name": step_name,
                "stage": str(stage.get("stage") or ""), "done": counted.get("done"), "total": counted.get("total"),
                "reason": str(job.get("waiting_reason") or "")}
