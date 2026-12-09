"""Command-line entry point; the code is voyager/jobrun.py."""
import sys

from voyager import jobrun as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
