"""The session bridge's state (T2), kept in memory: the last post of the userscript from each Splunk instance, what
script sent it (version, the instances it runs on, how it read the cookies) and whether it came from a keep-alive
tab. Settings shows it; the investigation page warns when no keep-alive tab posts during a long run (T3).

Nothing here is a secret: cookies are never kept, only when and how they arrived."""
import threading
import time

USERSCRIPT_VERSION = "0.8"
CONNECTED_S = 90                        # the script posts every 30 s: three missed posts mean no tab
COOKIE_APIS = ("gm", "gm-no-httponly", "document")

_lock = threading.Lock()
_seen = {}                              # origin -> {"t", "version", "matches", "cookie_api", "keepalive_t"}
_refused = [None]                       # when a tab of an origin no longer configured last posted


def reset():
    with _lock:
        _seen.clear()
        _refused[0] = None


def _origin(m):
    s = str(m).strip().lower()
    return s[:-2] if s.endswith("/*") else s.rstrip("/")


def _script(s):
    """The script block of a post as (version, matches, cookie_api); anything malformed reads as unknown."""
    if not isinstance(s, dict):
        return None, None, None
    v = s.get("version")
    m = s.get("matches")
    api = s.get("cookie_api")
    return (v[:20] if isinstance(v, str) else None,
            frozenset(_origin(x) for x in m[:100] if isinstance(x, str)) if isinstance(m, list) else None,
            api if api in COOKIE_APIS else None)


def seen(origin, script=None, keepalive=False, now=None):
    """Record a post from origin (already checked against the configured instances)."""
    now = time.time() if now is None else now
    version, matches, api = _script(script)
    with _lock:
        e = _seen.setdefault(origin, {"keepalive_t": None})
        e.update(t=now, version=version, matches=matches, cookie_api=api)
        if keepalive:
            e["keepalive_t"] = now


def refused(now=None):
    """A post from an origin no longer configured: its script runs on a replaced instance, so Settings asks for a
    reinstall. Only the time is kept (no origin, no cookie)."""
    with _lock:
        _refused[0] = time.time() if now is None else now


def state(origins, now=None, max_age=CONNECTED_S):
    """Every configured origin with what was last seen from it. The script only has to deliver the session (owner,
    2026-12-09), so "reinstall" means a session cannot arrive: a seen script was installed without one of the
    configured instances, or a tab of an instance no longer configured posts. An older version that delivers the
    session is information only ("update_available")."""
    now = time.time() if now is None else now
    want = frozenset(_origin(o) for o in origins)
    with _lock:
        seen_now = {o: dict(e) for o, e in _seen.items()}
        refused_t = _refused[0]
    from voyager import voyager_settings
    out = []
    for o in origins:
        ka_url = voyager_settings.keepalive_url(o) or f"{o}/en-US/app/launcher/home?voyager_keepalive=1#voyager"
        e = seen_now.get(o)
        if e is None:
            out.append({"origin": o, "connected": False, "last_seen": None, "version": None, "version_ok": False,
                        "matches_ok": False, "cookie_api": None, "keepalive": False, "keepalive_url": ka_url})
            continue
        out.append({"origin": o, "connected": now - e["t"] <= max_age, "last_seen": e["t"], "version": e["version"],
                    "version_ok": e["version"] == USERSCRIPT_VERSION,
                    "matches_ok": e["matches"] is None or want <= e["matches"],   # unknown (older script): it posts
                    "cookie_api": e["cookie_api"],
                    "keepalive": e["keepalive_t"] is not None and now - e["keepalive_t"] <= max_age,
                    "keepalive_url": ka_url})
    return {"script_version": USERSCRIPT_VERSION, "instances": out,
            "reinstall": any(i["last_seen"] is not None and not i["matches_ok"] for i in out)
            or (refused_t is not None and now - refused_t <= max_age),
            "update_available": any(i["last_seen"] is not None and not i["version_ok"] for i in out)}


def keepalive_open(origin=None, max_age=CONNECTED_S, now=None):
    """True when a keep-alive tab of origin (any instance when origin is None) posted within max_age seconds."""
    now = time.time() if now is None else now
    with _lock:
        es = _seen.values() if origin is None else [_seen[origin]] if origin in _seen else []
        return any(e["keepalive_t"] is not None and now - e["keepalive_t"] <= max_age for e in es)
