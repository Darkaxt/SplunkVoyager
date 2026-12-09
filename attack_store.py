"""Command-line entry point; the code is voyager/attack_store.py."""
import sys

from voyager import attack_store as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
