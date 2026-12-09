"""The auth plugin's parsers: one module per log family, each with SOURCETYPES, a list of (lower-case substring of
the sourcetype, parser). A parser takes the event's _raw and its base fields (t, sourcetype, host, raw) and returns
a list of authentication events (dicts); the first module whose substring the sourcetype contains parses it."""
from voyager.analyzers.auth.parsers import linux, oracle, windows

MODULES = (oracle, windows, linux)            # in this order: the first match wins
TABLE = [(sub, p) for m in MODULES for sub, p in m.SOURCETYPES]
SUBSTRINGS = tuple(dict.fromkeys(sub for sub, _ in TABLE))


def parser_for(st):
    s = (st or "").lower()
    for sub, p in TABLE:
        if sub in s:
            return p
    return None
