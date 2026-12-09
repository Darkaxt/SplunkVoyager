"""Command-line entry point; the code is voyager/auth_samples.py."""
import sys

from voyager import auth_samples as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
