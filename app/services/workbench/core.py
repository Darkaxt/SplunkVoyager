"""Paths, state files and step builders every part of the workbench shares; owns INV_ROOT."""
import json
import re
import time
from datetime import datetime
from urllib.parse import urlsplit
from pathlib import Path
from functools import wraps

from voyager import voyager_settings
from voyager import common, rebuild
from app.config import DATA_DIR
from app.services import bridge


ROOT = Path(__file__).resolve().parents[3]
INV_ROOT = Path(DATA_DIR) / "investigations"
PY = "{python}"   # replaced by jobrun with its own interpreter


def _now():
    return datetime.now().isoformat(timespec="seconds")


def _read(p, default=None):
    """A JSON state file, or default. Files are only ever replaced whole, so a failed read is a file being
    replaced at that instant (Windows): one quick second try, no sleeping loop on the request path."""
    for attempt in range(2):
        try:
            return json.loads(Path(p).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default
        except (OSError, ValueError):
            if attempt == 0:
                time.sleep(0.05)
    return default


def _write(p, data):
    common.write_json_atomic(p, data)


def _modify_job(jd, fn):
    """Change a job's job.json under the lock the runner uses too."""
    from voyager import jobrun
    return jobrun.modify(Path(jd) / "job.json", fn)


def slugify(name):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "investigation"
    base, i = s, 2
    while (INV_ROOT / s).exists():
        s, i = f"{base}-{i}", i + 1
    return s


def inv_dir(slug):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug or ""):
        raise ValueError("bad investigation id")
    d = INV_ROOT / slug
    if not (d / "investigation.json").is_file():
        raise FileNotFoundError(slug)
    return d


def check_job_id(jid):
    """A job or run id from a request names one folder: no path separators (a backslash too, on Windows) and never
    "." or "..", which would reach the investigation's folder or beyond."""
    if not re.fullmatch(r"[\w-][\w.-]*", jid or ""):
        raise ValueError("bad job id")
    return jid


def _tail(path, n):
    """The last n lines of a file, reading only its end."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            end = fh.tell()
            size, data = 0, b""
            while end > 0 and data.count(b"\n") <= n:
                size = min(end, max(65536, size * 2))
                fh.seek(end - size)
                data = fh.read(size) + data
                end -= size
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")   # logs written in text mode on Windows
        return "".join(text.splitlines(keepends=True)[-n:])
    except OSError:
        return ""


def _case_writer(fn):
    @wraps(fn)
    def guarded(slug, *args, **kwargs):
        d = inv_dir(slug)
        with rebuild.admission(d):
            rebuild.require_available(d)
            return fn(slug, *args, **kwargs)
    return guarded


def _keepalive(d):
    """Whether a keep-alive tab of the investigation's Splunk posted lately (of any, when it has none)."""
    try:
        u = urlsplit(_instance(d)["base"])
    except ValueError:
        return bridge.keepalive_open()
    return bridge.keepalive_open(f"{u.scheme}://{u.netloc}".lower())


def _keepalive_url(d):
    """Managed keep-alive landing URL for this investigation's Splunk instance (empty if none configured)."""
    try:
        inst = _instance(d)
    except ValueError:
        return voyager_settings.keepalive_url()
    return voyager_settings.keepalive_url(inst.get("name") or inst.get("base"))


def _instance(d):
    """The investigation's Splunk instance (falls back to the default one if it was removed from Settings)."""
    inst = voyager_settings.instance(_read(d / "investigation.json", {}).get("instance") or None)
    if not inst.get("base"):
        raise ValueError("Add a Splunk instance in Settings first")
    return inst


def _common_export_args(d):
    """Where and how searches run: --base/--locale/--app of the investigation's instance."""
    s = voyager_settings.load()
    inst = _instance(d)
    args = ["--base", inst["base"], "--locale", inst["locale"], "--max-jobs", str(s.get("max_jobs") or 2)]
    if inst.get("app"):
        args += ["--app", inst["app"]]
    return args


def _requests_path(nd):
    """The run's merged requests: compressed (since 2026-12-01), or plain from an earlier merge."""
    return nd / "requests.jsonl" if (nd / "requests.jsonl").is_file() and not (nd / "requests.jsonl.gz").is_file() \
        else nd / "requests.jsonl.gz"


def _analysis_steps(nd, title="Attack map", low_memory=False):
    pa = ROOT / "payload_analyzer"
    return [
        # two stages streamed through a JSON Lines intermediate (pipeline loads it whole: MemoryError on big logs)
        {"name": "Payload analysis", "argv": [PY, "-m", "voyager.network_feed", "analyse",
                                              str(_requests_path(nd)), "-o", str(nd / "analysis.json")]
                                             + (["--low-memory"] if low_memory else [])},
        # every payload and request group in a SQLite store: what the attack map and SQL queries read
        {"name": "Attack store", "argv": [PY, "-m", "voyager.attack_store", "build", str(nd / "analysis.json")]},
        # the report and the map load their input whole: they get a view that fits in memory (all of a small
        # analysis); the full analysis is compressed to analysis.json.gz and the findings read all of it
        {"name": "Report view", "argv": [PY, "-m", "voyager.network_feed", "view", str(nd / "analysis.json")]},
        {"name": "HTML report", "argv": [PY, "-I", str(pa / "report_builder.py"), str(nd / "analysis.view.json"),
                                         "-o", str(nd / "report.html")]},
        {"name": "Findings and credentials", "argv": [PY, "-m", "voyager.network_feed", "iocs",
                                                             str(nd / "analysis.json"), "-o", str(nd / "findings")]},
        _report_step(nd.parent.parent),
    ]


def get_investigation_meta(slug):
    return _read(inv_dir(slug) / "investigation.json", {})


def job_title(slug, jid):
    return (_read(inv_dir(slug) / "jobs" / jid / "job.json", {}) or {}).get("title") or jid


def _report_step(d):
    """K1: the incident report written again, the last step of every job that changes what it tells."""
    title = _read(d / "investigation.json", {}).get("name", "") or d.name
    return {"name": "Incident report", "argv": [PY, "-m", "voyager.analyzers.run", "incident", str(d),
                                                "--title", f"{title}: Incident report"]}


def _entity_progress(ed):
    """The manifests an entity search's progress is read from: Stage 1 and raw pulls of seeds and groups."""
    return ([str(ed / sub / "*" / "stage1" / "manifest.json") for sub in ("seeds", "groups")]
            + [str(ed / sub / "*" / "raw" / "*" / "manifest.json") for sub in ("seeds", "groups")])


def _cred_step(d):
    """Y1: the passwords the report found in clear searched as mapped values, the report written again,
    until no new one is found. None without a Splunk instance. No value is on its command line: the search reads
    them from the investigation's files."""
    try:
        common = _common_export_args(d)
    except (ValueError, TypeError, KeyError):         # no Splunk instance configured
        return None
    inv = _read(d / "investigation.json", {})
    ed = d / "entities"
    seeds = [PY, "-m", "voyager.pivot_graph", "seeds", str(ed), f"--earliest={inv.get('earliest') or '-30d'}",
             f"--latest={inv.get('latest') or 'now'}", "--max-events", "500000"] + common
    return {"name": "Search what the report found",
            "argv": [PY, "-m", "voyager.cred_seeds", str(ed), "--seeds", json.dumps(seeds),
                     "--report", json.dumps(_report_step(d)["argv"])],
            "progress": [str(ed / "groups" / "*" / "stage1" / "manifest.json"),
                         str(ed / "groups" / "*" / "raw" / "*" / "manifest.json")]}


def _with_creds(d, steps):
    """Y1 (the owner's rule: auto-expansion covers leaked passwords): an entity or report job ends with the search of
    the passwords its report found in clear (545f837 had gated them behind a confirmation the owner never asked for)."""
    c = _cred_step(d)
    return steps + [c] if c else steps
