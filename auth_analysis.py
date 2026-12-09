"""Command-line entry point; the code is voyager/auth_analysis.py."""
import sys

from voyager import auth_analysis as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
