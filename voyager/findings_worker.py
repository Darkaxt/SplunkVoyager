"""Reading a network run's findings away from the web server: large lists (millions of values) or a Release 4
findings.json (read whole) are read in a separate low-priority process, which exits afterwards, so the server
keeps only what the page shows and its memory and CPU stay free."""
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


def overview(nd, bl, n):
    from voyager import findings_store
    return findings_store.overview(nd, bl, n)


def page(nd, bl, which, offset, limit):
    from voyager import findings_store
    return findings_store.page(nd, bl, which, offset, limit)


def convert(nd):
    from voyager import findings_store
    return findings_store.convert(nd)
