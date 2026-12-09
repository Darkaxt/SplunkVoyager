"""Command-line entry point; the code is voyager/network_feed.py."""
import sys

from voyager import network_feed as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
