"""Command-line entry point; the code is voyager/exportfiles.py."""
import sys

from voyager import exportfiles as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
