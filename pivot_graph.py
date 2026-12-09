"""Command-line entry point; the code is voyager/pivot_graph.py."""
import sys

from voyager import pivot_graph as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
