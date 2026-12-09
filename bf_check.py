"""Command-line entry point; the code is voyager/bf_check.py."""
import sys

from voyager import bf_check as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
