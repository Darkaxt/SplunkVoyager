"""Release 4 name of voyager.analyzers.auth.samples (U1: `python -m voyager.auth_samples` keeps its arguments)."""
import sys

from voyager.analyzers.auth import samples as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
