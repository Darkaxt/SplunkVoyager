"""Command-line entry point; the code is voyager/splunk_export.py."""
import sys

from voyager import splunk_export as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
