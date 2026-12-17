"""Shared settings for the web app and the command-line tools.

Stored in data/settings.json next to this file (never committed). Holds one or more Splunk instances, one of
them the default. Environment variables override the default instance: SPLUNK_BASE, SPLUNK_LOCALE, SPLUNK_APP;
and VOYAGER_URL the app's own address.

For code written for a single instance, load() also returns the default instance's values as splunk_base,
splunk_locale and splunk_app. splunk_url() follows the instance selected with use_instance() (per request or
thread), else the default.
"""
import contextlib
import contextvars
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from voyager import common

HERE = Path(__file__).resolve().parents[1]          # the repository root

DEFAULTS = {
    "instances": [],            # [{"name", "base", "locale", "app"}]
    "default_instance": "",
    "voyager_url": "http://localhost:8080",
    "max_jobs": 2,              # Splunk searches per module running at once
    "keep_awake": True,         # keep host awake and display on (Windows SetThreadExecutionState) while jobs run
    "dim_idle_minutes": 5,      # dim the laptop screen after this many idle minutes while the app runs (0 = off)
    "auto_compact": True,       # idle storage compaction of stored investigations (owner's choice; Settings)
    "auto_update": "apply",     # apply: install new versions from GitHub and restart | check: only show them | off
    "update_interval": 30,      # minutes between checks
    "update_require_signed": False,  # only install a new version whose commit `git verify-commit` accepts
    "blocklist": None,          # text, see blocklist.py (None = its default list)
    "blocklist_single_label": True,
    "transforms_dir": "",       # in-house transforms and machines (*.json), added to or overriding the built-ins
    "splunk_quota_mb": 1500,    # hold new Splunk jobs while one run's jobs use this much search disk (0 = off)
    # source reporting (stage 4); the GitHub token and the proxy password are in data/secrets.json (DPAPI)
    "source_repo": "",          # owner/name of the private repository that gets shape-only issues
    "proxy_url": "",            # http://host:port for GitHub, empty = direct (or the system's proxy variables)
    "proxy_user": "",           # the proxy's own user (Basic authentication), empty = none
    "posting_enabled": False,   # nothing is sent until this is on
    "publish_status": True,      # only used while posting is enabled and a private repo is configured
    "coverage_target": 70,      # percent of events a real parser should understand before the shared graph
    "profile_refresh_days": 7,  # the profiler skips sourcetypes profiled more recently
    "shape_key_words": "",      # the owner's extra generic key words for the anonymiser
    "source_families": "",      # L1 fallback (settings.json only): "st-0123456789=http st-...=windows"
    # analyzers (stage 6)
    "analyzer_path": "",        # a folder of in-house analyzer plugins (*.py), added to the built-in ones
    "field_sourcetypes": [],    # sourcetypes whose Splunk-extracted fields a parser may use (lower case, exact)
}
INSTANCE_DEFAULTS = {"name": "", "base": "", "locale": "en-US", "app": ""}

# Every environment variable Voyager reads (A3): name -> (default, what it does). Read them with env(); the README
# lists them all.
ENV = {
    "SPLUNK_BASE": (None, "Splunk web address; overrides the default instance's"),
    "SPLUNK_LOCALE": (None, "Splunk web locale (en-US); overrides the default instance's"),
    "SPLUNK_APP": (None, "Splunk app the searches run in; overrides the default instance's"),
    "SPLUNK_COOKIE": (None, "a Cookie header for splunk_export.py, used before any other session source"),
    "VOYAGER_URL": (None, "the address the exporters reach Voyager at; overrides the voyager_url setting"),
    "VOYAGER_HOST": ("127.0.0.1", "the address run.py listens on"),
    "VOYAGER_PORT": ("8080", "the port run.py listens on"),
    "VOYAGER_DEBUG": (None, "1 runs the web app in Flask debug mode"),
    "SECRET_KEY": (None, "the web app's session key; a random one per start when unset"),
    "VOYAGER_SETTINGS": (None, "the settings file (default data/settings.json); the tests point it at a temporary one"),
    "VOYAGER_CHILD": (None, "set to 1 by run.py's supervisor for the server process it restarts after updates"),
    "SPLUNKVOYAGER_DEBUG": ("false", "true logs every Splunk request and answer (run.py --debug sets it)"),
    "SPLUNKVOYAGER_STANDALONE": ("false", "true runs the terminal monitor without the web app"),
    "VOYAGER_MERGE_BUCKET_ROWS": ("300000", "export rows per on-disk bucket when merging an older network export"),
    "VOYAGER_ANALYSIS_MEMORY_GB": (None, "memory budget of a network analysis (default a quarter of the RAM)"),
    "VOYAGER_ANALYSIS_WORKERS": (None, "parallel analysis workers (default half the cores, at most 6)"),
    "VOYAGER_REPORT_UNITS": (None, "work units per HTML report slice of a network analysis"),
    "VOYAGER_STAGE_FILE": (None, "set by the job runner for each step: the file the step writes its current stage to"),
    "VOYAGER_PDF_BROWSER": (None, "the browser the PDF report is printed with (default: Edge, Chrome or Brave found)"),
    "PROGRAMFILES": (r"C:\Program Files", "Windows: where the PDF printer looks for a browser"),
    "PROGRAMFILES(X86)": (r"C:\Program Files (x86)", "Windows: where the PDF printer looks for a browser"),
    "LOCALAPPDATA": (None, "Windows: where the PDF printer looks for a per-user browser"),
}


def env(name):
    """An environment variable Voyager reads, or its default; a name not in ENV is a bug (KeyError)."""
    default = ENV[name][0]
    return os.environ.get(name, default)


SETTINGS_PATH = Path(env("VOYAGER_SETTINGS")) if env("VOYAGER_SETTINGS") else HERE / "data" / "settings.json"
_current = contextvars.ContextVar("voyager_splunk_instance", default=None)


def host_of(url_or_host):
    s = (url_or_host or "").strip().lower()
    if "://" in s:
        return (urlsplit(s).hostname or "").lower()
    return s.lstrip(".").split(":")[0].split("/")[0]


def _clean_instance(i):
    i = {**INSTANCE_DEFAULTS, **{k: str(v or "").strip() for k, v in (i or {}).items() if k in INSTANCE_DEFAULTS}}
    u = urlsplit(i["base"])
    if i["base"]:
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError(f"Splunk URL must look like https://splunk.example.com (got {i['base']!r})")
        i["base"] = f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"
    i["locale"] = (i["locale"] or "en-US").strip("/")
    i["name"] = i["name"] or host_of(i["base"]) or "splunk"
    return i


def load():
    raw = {}
    try:
        raw = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    s = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    insts = []
    for i in s.get("instances") or []:
        try:
            insts.append(_clean_instance(i))
        except ValueError:
            continue
    if not insts and raw.get("splunk_base"):      # settings written by the single-instance version
        insts.append(_clean_instance({"base": raw["splunk_base"], "locale": raw.get("splunk_locale"),
                                      "app": raw.get("splunk_app")}))
    s["instances"] = insts
    names = [i["name"] for i in insts]
    if s["default_instance"] not in names:
        s["default_instance"] = names[0] if names else ""
    if env("VOYAGER_URL"):
        s["voyager_url"] = env("VOYAGER_URL")
    d = dict(next((i for i in insts if i["name"] == s["default_instance"]), INSTANCE_DEFAULTS))
    if env("SPLUNK_BASE"):
        d.update(base=env("SPLUNK_BASE").rstrip("/"), name=d["name"] or host_of(env("SPLUNK_BASE")))
    if env("SPLUNK_LOCALE"):
        d["locale"] = env("SPLUNK_LOCALE")
    if env("SPLUNK_APP"):
        d["app"] = env("SPLUNK_APP")
    s["default"] = d
    if s.get("blocklist") is None:
        from voyager import blocklist
        s["blocklist"] = blocklist.DEFAULT
    s["splunk_base"], s["splunk_locale"], s["splunk_app"] = d["base"], d["locale"] or "en-US", d["app"]
    return s


def save(values):
    s = load()
    if "instances" in values:
        insts, seen = [], set()
        for i in values["instances"] or []:
            if not (i or {}).get("base", "").strip():
                continue
            c = _clean_instance(i)
            if c["name"].lower() in seen:
                raise ValueError(f"two instances are named {c['name']!r}")
            seen.add(c["name"].lower())
            insts.append(c)
        s["instances"] = insts
    elif "splunk_base" in values:               # single-instance callers: update the default instance
        c = _clean_instance({"base": values.get("splunk_base"), "locale": values.get("splunk_locale"),
                             "app": values.get("splunk_app"), "name": s["default_instance"]})
        s["instances"] = [c] + [i for i in s["instances"] if i["name"] != c["name"]]
        s["default_instance"] = c["name"]
    if "default_instance" in values:
        s["default_instance"] = str(values["default_instance"] or "")
    if "voyager_url" in values:
        s["voyager_url"] = str(values["voyager_url"]).strip() or DEFAULTS["voyager_url"]
    if "max_jobs" in values:
        s["max_jobs"] = max(1, min(10, int(values["max_jobs"])))
    if "keep_awake" in values:
        s["keep_awake"] = bool(values["keep_awake"])
    if "auto_compact" in values:
        s["auto_compact"] = bool(values["auto_compact"])
    if "dim_idle_minutes" in values:
        s["dim_idle_minutes"] = max(0, min(240, int(values["dim_idle_minutes"] or 0)))
    if "auto_update" in values:
        if values["auto_update"] not in ("apply", "check", "off"):
            raise ValueError("auto_update must be apply, check or off")
        s["auto_update"] = values["auto_update"]
    if "update_interval" in values:
        s["update_interval"] = max(5, min(1440, int(values["update_interval"])))
    if "blocklist" in values:
        from voyager import blocklist
        text = str(values["blocklist"] or "").replace("\r\n", "\n")
        errs = blocklist.Blocklist(text).errors
        if errs:
            raise ValueError("blocklist: " + "; ".join(errs[:5]))
        s["blocklist"] = text
    if "transforms_dir" in values:
        s["transforms_dir"] = str(values["transforms_dir"] or "").strip()
    if "splunk_quota_mb" in values:
        s["splunk_quota_mb"] = max(0, min(100000, int(values["splunk_quota_mb"])))
    if "source_repo" in values:
        repo = str(values["source_repo"] or "").strip()
        if repo and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("source repository must look like owner/name")
        s["source_repo"] = repo
    if "proxy_url" in values:
        p = str(values["proxy_url"] or "").strip().rstrip("/")
        u = urlsplit(p)
        if p and (u.scheme not in ("http", "https") or not u.hostname or u.username or u.path):
            raise ValueError("proxy must look like http://proxy.example:8080 (user and password go in their own fields)")
        s["proxy_url"] = p
    if "proxy_user" in values:
        s["proxy_user"] = str(values["proxy_user"] or "").strip()
    if "posting_enabled" in values:
        s["posting_enabled"] = bool(values["posting_enabled"])
    if "publish_status" in values:
        s["publish_status"] = bool(values["publish_status"])
    if "coverage_target" in values:
        s["coverage_target"] = max(50, min(95, int(values["coverage_target"])))
    if "profile_refresh_days" in values:
        s["profile_refresh_days"] = max(1, min(90, int(values["profile_refresh_days"])))
    if "shape_key_words" in values:
        s["shape_key_words"] = " ".join(str(values["shape_key_words"] or "").lower().split())
    if "source_families" in values:
        from voyager import families
        s["source_families"] = " ".join(f"{k}={v}" for k, v in
                                        families.parse_bindings(str(values["source_families"] or "").lower()).items())
    if "analyzer_path" in values:
        s["analyzer_path"] = str(values["analyzer_path"] or "").strip()
    if "field_sourcetypes" in values:
        v = values["field_sourcetypes"] or []
        if isinstance(v, str):
            v = v.splitlines()
        seen = []
        for x in v:
            x = str(x).strip().lower()
            if x and x not in seen:
                seen.append(x)
        s["field_sourcetypes"] = seen
    if "blocklist_single_label" in values:
        s["blocklist_single_label"] = bool(values["blocklist_single_label"])
    names = [i["name"] for i in s["instances"]]
    if s["default_instance"] not in names:
        s["default_instance"] = names[0] if names else ""
    out = {k: s[k] for k in DEFAULTS}
    common.write_json_atomic(SETTINGS_PATH, out)
    return load()


def get(key):
    return load()[key]


def instance(ref=None):
    """Instance by name, URL or cookie domain (host or parent domain); None/unknown -> the default."""
    s = load()
    if ref:
        r = str(ref).strip().lower()
        for i in s["instances"]:
            if i["name"].lower() == r:
                return i if i["name"] != s["default"]["name"] else s["default"]
        h = host_of(r)
        for i in s["instances"]:
            ih = host_of(i["base"])
            if h and (ih == h or ih.endswith("." + h) or h.endswith("." + ih)):
                return i if i["name"] != s["default"]["name"] else s["default"]
    return s["default"]


@contextlib.contextmanager
def use_instance(ref):
    """splunk_url() inside this block goes to the instance matching ref (name, URL or cookie domain)."""
    tok = _current.set(instance(ref) if ref else None)
    try:
        yield
    finally:
        _current.reset(tok)


def splunk_url(path):
    """Splunk Web URL for a path such as 'config' or 'splunkd/__raw/services/...'."""
    i = _current.get() or load()["default"]
    if not i.get("base"):
        raise RuntimeError("Splunk URL not set: open Settings in Voyager, or set SPLUNK_BASE")
    return f"{i['base']}/{(i.get('locale') or 'en-US').strip('/')}/{path.lstrip('/')}"


def origins():
    """Origins of all configured instances (for the CORS rule and the userscript)."""
    s = load()
    out = []
    for i in s["instances"] + [s["default"]]:
        u = urlsplit(i.get("base") or "")
        if u.scheme and u.netloc:
            o = f"{u.scheme}://{u.netloc}".lower()
            if o not in out:
                out.append(o)
    return out


def keepalive_url(ref=None):
    """Direct Splunk Web landing URL for SplunkVoyager's managed keep-alive tab.
    Targets /{locale}/app/launcher/home directly so Splunk skips root redirects, carries ?voyager_keepalive=1
    and #voyager (backward-compatible with v0.7), while window.open(..., 'splunkvoyager-keepalive') sets
    window.name which survives SSO and Splunk Web redirects."""
    i = instance(ref)
    base = (i.get("base") or "").rstrip("/")
    if not base:
        return ""
    locale = (i.get("locale") or "en-US").strip("/") or "en-US"
    return f"{base}/{locale}/app/launcher/home?voyager_keepalive=1#voyager"
