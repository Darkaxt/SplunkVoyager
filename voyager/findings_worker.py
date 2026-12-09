"""Reading a network run's findings.json away from the web server: a large file (millions of payloads) is
parsed in a separate low-priority process, which exits afterwards, so the server keeps only what the page
shows and its memory and CPU stay free."""
import json
import os
import sys


def low_priority():
    try:
        if sys.platform == "win32":
            import ctypes
            k = ctypes.windll.kernel32
            k.SetPriorityClass(k.GetCurrentProcess(), 0x4000)          # BELOW_NORMAL_PRIORITY_CLASS
        else:
            os.nice(10)
    except Exception:
        pass


def _filtered(path, bl):
    from voyager import blocklist
    with open(path, encoding="utf-8") as fh:
        return blocklist.filter_findings(json.load(fh), bl)


def page(path, bl, n):
    f = _filtered(path, bl) or {}
    hid = f.get("hidden") or {}
    creds = f.get("credentials") or []
    return {
        "categories": f.get("categories"),
        "sources": (f.get("sources") or [])[:n], "sources_total": len(f.get("sources") or []),
        "callbacks": (f.get("callbacks") or [])[:n], "callbacks_total": len(f.get("callbacks") or []),
        "hidden": {k: (hid.get(k) or [])[:n] for k in ("sources", "callbacks")},
        "hidden_total": {k: len(hid.get(k) or []) for k in ("sources", "callbacks")},
        "credentials_total": len(creds),
        "credential_sites": list(dict.fromkeys(c.get("site") for c in creds))[:6],
    }


def one_list(path, bl, which):
    f = _filtered(path, bl) or {}
    if which in ("sources", "callbacks"):
        return f.get(which) or []
    return (f.get("hidden") or {}).get(which.split("-", 1)[1]) or []
