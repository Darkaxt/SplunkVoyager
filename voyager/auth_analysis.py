"""Release 4 name of voyager.analyzers.auth.report (U1: `python -m voyager.auth_analysis` keeps its arguments)."""
import sys

from voyager.analyzers.auth import report as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
