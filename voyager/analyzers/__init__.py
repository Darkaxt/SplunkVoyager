"""Analyzer plugins (P): the registry.

Built-in analyzers are the modules and packages of this folder that define ANALYZER; in-house ones are the *.py
files of the folder in the analyzer_path setting. A plugin that fails to import, or defines no analyzer, is listed
as a BrokenAnalyzer with its error; the others still load.
"""
import importlib
import importlib.util
import pkgutil
import sys
import traceback
from pathlib import Path

from voyager.analyzers.base import Analyzer, consumes_error

HERE = Path(__file__).resolve().parent
NOT_PLUGINS = {"base", "facts", "run", "typed_common"}
# what a parser sees of an event whose sourcetype is not on the field_sourcetypes allowlist (P5)
META = ("_raw", "_time", "host", "index", "source", "sourcetype")


class BrokenAnalyzer:
    broken = True
    module = False
    consumes = {}
    joins = ()
    title = ""
    outputs = ()
    description = ""
    labels = {}

    def __init__(self, name, path, error, declared_module=False):
        self.name, self.path, self.error = name, str(path), error
        self.title = name
        self.declared_module = declared_module   # #56: a module rejected for its declaration: coverage unavailable

    def selects(self, event):
        return False

    def __repr__(self):
        return f"<broken analyzer {self.name}: {self.error}>"


def _error():
    return traceback.format_exc(limit=-3).strip()


def _declaration_error(a):
    """consumes_error, isolated: a declaration that cannot even be checked breaks this plugin only."""
    try:
        return consumes_error(a)
    except Exception as e:                       # noqa: BLE001 - the plugin is listed as broken with the reason
        return f"its declaration cannot be checked ({type(e).__name__}: {e})"


def _reserved():
    """The incident report's own coverage rows: a module may not take one of their names."""
    from voyager.analyzers.incident.coverage import MODULE_LABELS
    return frozenset(MODULE_LABELS)


def _read(a, attr, default=None):
    """One declaration attribute, guarded: a property that raises reads as the default (#56)."""
    try:
        return getattr(a, attr, default)
    except Exception:                            # noqa: BLE001 - the plugin is listed as broken, never read again
        return default


def _take(mod, key, path, found):
    a = getattr(mod, "ANALYZER", None)
    name = _read(a, "name") if isinstance(a, Analyzer) else None
    if not isinstance(name, str) or not name.strip():
        found[key] = BrokenAnalyzer(key, path, "defines no ANALYZER (an Analyzer instance with a name: nonempty text)")
    elif a.name in found:
        found[key] = BrokenAnalyzer(key, path, f"analyzer name {a.name!r} is already used by {found[a.name]!r}")
    elif err := _declaration_error(a):
        sys.stderr.write(f"analyzer {key}: rejected ({err})\n")
        found[key] = BrokenAnalyzer(key, path, err, declared_module=bool(_read(a, "module", False)))
    elif a.module and a.name in _reserved():
        found[key] = BrokenAnalyzer(key, path, f"analyzer name {a.name!r} is reserved for the incident report's own "
                                               "coverage row")
    else:
        found[a.name] = a


def discover(extra_path=None):
    """Every analyzer: name -> Analyzer, or BrokenAnalyzer (keyed by its module name)."""
    found = {}
    for info in sorted(pkgutil.iter_modules([str(HERE)]), key=lambda i: i.name):
        if info.name in NOT_PLUGINS or info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{__name__}.{info.name}")
        except Exception:
            found[info.name] = BrokenAnalyzer(info.name, HERE / info.name, _error())
            continue
        _take(mod, info.name, HERE / info.name, found)
    folder = Path(extra_path) if extra_path else None
    if folder is None or not folder.is_dir():
        return found
    for path in sorted(folder.glob("*.py")):
        key = path.stem
        if key.startswith("_"):
            continue
        if key in found:
            found[key + ".py"] = BrokenAnalyzer(key, path, f"the name {key!r} is already used by {found[key]!r}")
            continue
        modname = f"voyager_inhouse_analyzers.{key}"
        try:
            spec = importlib.util.spec_from_file_location(modname, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[modname] = mod                 # dataclasses and pickling look modules up by name
            spec.loader.exec_module(mod)
        except Exception:
            sys.modules.pop(modname, None)
            found[key] = BrokenAnalyzer(key, path, _error())
            continue
        _take(mod, key, path, found)
    return found


_cache = {}


def installed():
    """The analyzers of this process: discovered once per analyzer_path."""
    from voyager import voyager_settings
    path = voyager_settings.load().get("analyzer_path") or ""
    if path not in _cache:
        _cache[path] = discover(path or None)
    return _cache[path]


def get(name):
    """An installed analyzer by name, or None."""
    return installed().get(name)


def modules():
    """The installed typed and joins-only analyzers (4i), broken ones left out, in name order."""
    return [a for _, a in sorted(installed().items()) if not a.broken and a.module]


def allowlist(field_sourcetypes):
    """The field_sourcetypes setting as trusted_view's lookup set (build it once per pull, not per event)."""
    return frozenset(str(s).strip().lower() for s in field_sourcetypes or () if str(s).strip())


def allowlist_setting():
    from voyager import voyager_settings
    return allowlist(voyager_settings.load().get("field_sourcetypes"))


def trusted_view(event, field_sourcetypes):
    """The event as a parser may see it: Splunk's extracted fields only for allowlisted sourcetypes (exact,
    case-insensitive), else only _raw and the metadata (P5)."""
    allowed = field_sourcetypes if isinstance(field_sourcetypes, frozenset) else allowlist(field_sourcetypes)
    st = (event.get("sourcetype") or "").lower()
    if st and st in allowed:
        return dict(event)
    return {k: event[k] for k in META if k in event}
